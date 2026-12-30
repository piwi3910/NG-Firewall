#!/usr/bin/env python3
"""End-to-end test of the firewall in network namespaces.

Needs root, nft, ip, dnsmasq, dhclient, dig, conntrack, nc, haproxy and openssl. It builds an
internet, an inside network and a guest VLAN around a namespace that runs
ngfwd, then checks real traffic. Tests of the fast path and of PPPoE are
skipped on kernels without them, unless --require-all is given.
"""
import argparse, base64, http.client, json, os, shutil, signal, socket, subprocess, sys, tempfile, threading, time
import http.server

ap = argparse.ArgumentParser()
ap.add_argument("--ngfwd", required=True)
ap.add_argument("--require-all", action="store_true")
ap.add_argument("--only", default="", help="names of tests to run, such as objects,feed. The first always runs")
ap.add_argument("--speed", action="store_true", help="measure speed instead of testing. Everything shares this machine, so only the differences mean something")
ap.add_argument("--rules", default="/var/lib/suricata/rules/suricata.rules", help="signatures for the inspected path, with --speed")
ap.add_argument("--pebble", default="build/pebble", help="a test certificate authority, which make e2e builds")
args = ap.parse_args()
tmp = tempfile.mkdtemp(prefix="ngfw-e2e-")
os.chmod(tmp, 0o755)
procs, passed, failed, skipped = [], [], [], []
bins = os.path.dirname(os.path.abspath(args.ngfwd))


def sh(cmd, ns=None, check=True, timeout=30):
    if ns:
        cmd = f"ip netns exec {ns} " + cmd
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stdout}{r.stderr}")
    return r


def spawn(cmd, ns, name):
    log = open(f"{tmp}/{name}.log", "ab")
    p = subprocess.Popen(["ip", "netns", "exec", ns] + cmd, stdout=log, stderr=log)
    procs.append(p)
    return p


class Unix(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect(f"{tmp}/run/api.sock")


def api(method, path, body=None, want=(200, 204)):
    c = Unix("ngfw")
    c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
    r = c.getresponse()
    data = r.read()
    out = json.loads(data) if data else None
    if r.status not in want:
        raise RuntimeError(f"{method} {path}: {r.status} {out}")
    return out


def edit(change):
    d = api("GET", "/config/draft")
    change(d["config"])
    return api("PUT", "/config/draft", {"revision": d["revision"], "config": d["config"]})


def commit(change, **kw):
    d = edit(change)
    assert not d["problems"], d["problems"]
    return api("POST", "/config/commit", {"revision": d["revision"], **kw})


def reaches(ns, addr, port=80, udp=False, timeout=2):
    v6 = "-6" if ":" in addr else "-4"
    return sh(f"nc {v6} -z -w {timeout} {addr} {port}", ns, check=False).returncode == 0


def pings(ns, addr):
    return sh(f"ping -c 1 -W 1 {addr}", ns, check=False).returncode == 0


def test(f):
    try:
        f()
        passed.append(f.__doc__)
        print("PASS", f.__doc__, flush=True)
    except Exception as e:
        failed.append(f.__doc__)
        print("FAIL", f.__doc__, "-", type(e).__name__, "line", e.__traceback__.tb_next.tb_lineno, e, flush=True)


def skip(what, why):
    (failed if args.require_all else skipped).append(what)
    print("FAIL" if args.require_all else "SKIP", what, "-", why, flush=True)


def wait(cond, what, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if got := cond():
            return got
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for " + what)


def listen(ns, port, name):
    # Answers with the address the connection came from.
    code = (
        "import socketserver\n"
        "class H(socketserver.BaseRequestHandler):\n"
        " def handle(self): self.request.sendall(self.client_address[0].encode())\n"
        "class S(socketserver.ThreadingTCPServer):\n"
        " address_family=10; allow_reuse_address=True; daemon_threads=True\n"
        f"S(('::',{port}),H).serve_forever()\n"
    )
    spawn([sys.executable, "-c", code], ns, name)


def seen_as(ns, addr, port):
    r = sh(f"nc -w 2 {addr} {port}", ns, check=False)
    return r.stdout.replace("::ffff:", "").strip()


def has_flowtable():
    rules = "table inet t { flowtable f { hook ingress priority 0; devices = { x }; }; chain c { type filter hook forward priority 0; meta l4proto tcp flow add @f; }; }"
    r = subprocess.run(["unshare", "-n", "sh", "-c", "ip link add dev x type veth peer name y && nft -f -"], input=rules, text=True, capture_output=True)
    if r.returncode:
        print("no fast path:", r.stderr.strip()[:300])
    return r.returncode == 0


# ---- the network ----
NS = ["fw", "wan", "lan", "guest", "road"]


def setup():
    for n in NS:
        sh(f"ip netns del {n}", check=False)
        sh(f"ip netns add {n}")
        sh("ip link set lo up", n)
        sh("sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0", n)
    sh("ip link add wan0 netns fw type veth peer name eth0 netns wan")
    sh("ip link add lan0 netns fw type veth peer name trunk netns lan")
    # A VLAN-aware view of the trunk: untagged is inside, VLAN 20 is guest.
    sh("ip link add link trunk name v20 type vlan id 20", "lan")
    sh("ip link set v20 netns guest", "lan")
    for ns, dev, addrs in [
        ("fw", "wan0", ["203.0.113.2/24", "2001:db8:1::2/64"]),
        ("wan", "eth0", ["203.0.113.1/24", "2001:db8:1::1/64", "198.51.100.7/32", "198.51.100.8/32"]),
        ("fw", "lan0", ["192.168.1.1/24", "2001:db8:2::1/64"]),
        ("lan", "trunk", ["192.168.1.10/24", "2001:db8:2::10/64"]),
        ("guest", "v20", ["192.168.20.10/24"]),
    ]:
        for a in addrs:
            sh(f"ip addr add {a} dev {dev}", ns)
        sh(f"ip link set {dev} up", ns)
    sh("ip link add link lan0 name guest20 type vlan id 20", "fw")
    sh("ip addr add 192.168.20.1/24 dev guest20", "fw")
    sh("ip link set guest20 up", "fw")
    sh("ip route add default via 203.0.113.1", "fw")
    sh("ip route add default via 192.168.1.1", "lan")
    sh("ip -6 route add default via 2001:db8:2::1", "lan")
    sh("ip route add default via 192.168.20.1", "guest")
    sh("ip -6 route add 2001:db8:2::/64 via 2001:db8:1::2", "wan")
    sh("ip route add 192.168.0.0/16 via 203.0.113.2", "wan")  # lets the outside try
    sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1", "fw")
    for ns, port in [("wan", 80), ("wan", 8080), ("lan", 80), ("lan", 8443), ("guest", 80)]:
        listen(ns, port, f"listen-{ns}-{port}")


def start(fast):
    return spawn([args.ngfwd, "-state", f"{tmp}/state", "-run", f"{tmp}/run", "-log", f"{tmp}/log", "-root", f"{tmp}/root", "-listen", ":443",
                  "-services=false", "-tunnels", f"-fast-path={'true' if fast else 'false'}", "-ports", "wan0,lan0"], "fw", "ngfwd")


def configure(c):
    ifs = {i["name"]: i for i in c["interfaces"]}
    ifs["wan0"].update(mode="static", addresses=["203.0.113.2/24", "2001:db8:1::2/64"])
    ifs["lan0"].update(addresses=["192.168.1.1/24", "2001:db8:2::1/64"])
    c["interfaces"].append({"name": "guest20", "type": "vlan", "parent": "lan0", "vlanId": 20, "mode": "static", "addresses": ["192.168.20.1/24"]})
    c["zones"].append({"name": "guest", "interfaces": ["guest20"], "access": ["dns"]})
    c["routes"].append({"destination": "0.0.0.0/0", "gateway": "203.0.113.1"})
    c["policies"].append({"name": "guest-web", "from": "guest", "to": "outside", "services": ["web"], "action": "allow", "log": True})
    c["dhcp"].append({"interface": "guest20", "start": "192.168.20.100", "end": "192.168.20.110"})
    c["dns"]["hosts"] = [{"name": "nas", "address": "192.168.1.10"}]


def t_basic():
    "inside reaches the outside, the outside does not reach in"
    commit(configure)
    assert seen_as("lan", "203.0.113.1", 80) == "203.0.113.2", "no source NAT"
    assert pings("lan", "203.0.113.1")
    assert reaches("lan", "2001:db8:1::1"), "IPv6 out"
    assert not reaches("wan", "192.168.1.10") and not reaches("wan", "2001:db8:2::10")


def t_guest():
    "guest reaches the web outside, not the inside, and nothing else"
    assert reaches("guest", "203.0.113.1", 80)
    assert not reaches("guest", "203.0.113.1", 8080)
    assert not reaches("guest", "192.168.1.10") and not pings("guest", "192.168.1.10")
    m = {p["name"]: p["matches"] for p in api("GET", "/status/policies")}
    assert m["guest-web"] >= 1, m


def t_manage():
    "only zones with access reach the firewall itself"
    assert reaches("lan", "192.168.1.1", 443)
    assert not reaches("guest", "192.168.20.1", 443) and not reaches("guest", "192.168.1.1", 443)
    assert not reaches("wan", "203.0.113.2", 443) and not pings("wan", "203.0.113.2")


def t_dhcp_dns():
    "devices get an address and names from the firewall"
    conf = open(f"{tmp}/root/etc/ngfw/generated/dnsmasq.conf").read().replace("/var/lib/ngfw/", f"{tmp}/")
    open(f"{tmp}/dnsmasq.conf", "w").write(conf + "user=root\n")
    p = spawn(["dnsmasq", "-k", f"--conf-file={tmp}/dnsmasq.conf", f"--pid-file={tmp}/dnsmasq.pid", "--log-facility=-"], "fw", "dnsmasq")
    try:
        wait(lambda: sh("dig +short +time=1 +tries=1 @192.168.1.1 nas.home.arpa", "lan", check=False).stdout.strip() == "192.168.1.10", "a DNS answer")
        assert sh("dig +short +time=1 +tries=1 @192.168.20.1 nas", "guest", check=False).stdout.strip() == "192.168.1.10"
        r = subprocess.run(["ip", "netns", "exec", "guest", "timeout", "15", "dhclient", "-1", "-v", "-sf", "/bin/true", "-lf", f"{tmp}/dhclient.leases", "-pf", f"{tmp}/dhclient.pid", "v20"], capture_output=True, text=True)
        assert "bound to 192.168.20.1" in r.stderr, r.stderr[-300:]
    finally:
        sh(f"kill $(cat {tmp}/dhclient.pid)", check=False)
        p.terminate()


def t_port_forward():
    "port forwarding works only together with a policy"
    def nat(c):
        c["destinationNat"] = [{"name": "web", "from": "outside", "protocol": "tcp", "port": "8443", "target": "192.168.1.10"},
                               {"name": "alt", "from": "outside", "protocol": "tcp", "port": "9000", "target": "192.168.1.10", "targetPort": "80"}]
    commit(nat)
    assert not reaches("wan", "203.0.113.2", 8443)
    def pol(c):
        c["addresses"].append({"name": "server", "type": "static", "values": ["192.168.1.10"]})
        c["services"].append({"name": "alt", "protocol": "tcp", "ports": ["8443", "80"]})
        c["policies"].append({"name": "publish", "from": "outside", "to": "inside", "destinations": ["server"], "services": ["alt"], "action": "allow"})
    commit(pol)
    assert seen_as("wan", "203.0.113.2", 8443) == "203.0.113.1"
    assert reaches("wan", "203.0.113.2", 9000)


def t_objects():
    "groups, ranges and exclusion order decide by address"
    def f(c):
        c["addresses"] += [{"name": "one", "type": "static", "values": ["198.51.100.5-198.51.100.7"]},
                           {"name": "bad", "type": "dynamic"},
                           {"name": "blocked", "type": "group", "members": ["one", "bad"]}]
        c["policies"].insert(0, {"name": "block", "from": "inside", "to": "outside", "destinations": ["blocked"], "action": "reject"})
    commit(f)
    assert not reaches("lan", "198.51.100.7") and reaches("lan", "198.51.100.8") and reaches("lan", "203.0.113.1")


def t_dynamic():
    "a dynamic object changes traffic at once, without a commit, and survives a restart"
    global fwd
    before = api("GET", "/config/history")[0]["version"]
    api("POST", "/objects/bad/entries", {"add": ["198.51.100.8"]})
    assert not reaches("lan", "198.51.100.8")
    fwd.terminate(); fwd.wait()
    fwd = start(fast)
    wait(lambda: os.path.exists(f"{tmp}/run/api.sock") and ready(), "restart")
    assert not reaches("lan", "198.51.100.8"), "lost in restart"
    api("PUT", "/objects/bad/entries", {"entries": []})
    assert reaches("lan", "198.51.100.8")
    assert api("GET", "/config/history")[0]["version"] == before
    api("POST", "/objects/one/entries", {"add": ["1.1.1.1"]}, want=(409,))
    api("POST", "/objects/bad/entries", {"add": ["1.1.1.1 }; flush ruleset"]}, want=(422,))


def t_scanner():
    "policies to the firewall itself decide first, and can remember a scanner and block it everywhere"
    def f(c):
        c["addresses"].append({"name": "scanners", "type": "dynamic"})
        c["services"].append({"name": "telnet", "protocol": "tcp", "ports": ["23"]})
        c["policies"][:0] = [
            {"name": "drop-scanners", "from": "guest", "to": "firewall", "sources": ["scanners"], "action": "deny"},
            {"name": "drop-scanners-out", "from": "guest", "to": "outside", "sources": ["scanners"], "action": "deny"},
            {"name": "trap", "from": "guest", "to": "firewall", "services": ["telnet"], "action": "deny", "addSourceTo": "scanners", "addSourceMinutes": 5},
            {"name": "guest-admin", "from": "guest", "to": "firewall", "services": ["web"], "action": "allow"},
            {"name": "lan-admin", "from": "inside", "to": "firewall", "services": ["web"], "action": "reject"}]
    admin = lambda ns, a: reaches(ns, a, 443, timeout=1)
    commit(f)
    assert admin("guest", "192.168.20.1") and reaches("guest", "203.0.113.1") and not admin("lan", "192.168.1.1")
    reaches("guest", "192.168.20.1", 23, timeout=1)
    wait(lambda: not admin("guest", "192.168.20.1"), "the scanner to be blocked", 30)
    assert not reaches("guest", "203.0.113.1") and reaches("lan", "203.0.113.1")
    st = {o["name"]: o for o in api("GET", "/objects")}
    assert st["scanners"]["count"] == 1, st["scanners"]
    api("PUT", "/objects/scanners/entries", {"entries": []})
    wait(lambda: admin("guest", "192.168.20.1"), "the block to end", 30)
    commit(lambda c: c.update(policies=[p for p in c["policies"] if p["name"] not in ("drop-scanners", "drop-scanners-out", "trap", "guest-admin", "lan-admin")]))


def t_monitor():
    "a monitor that goes down changes an object and switches a route, and back"
    def f(c):
        c["addresses"].append({"name": "alarm", "type": "dynamic"})
        c["actions"] = [{"name": "raise", "type": "add-address", "object": "alarm", "address": "198.51.100.8"},
                        {"name": "clear", "type": "remove-address", "object": "alarm", "address": "198.51.100.8"}]
        c["monitors"] = [{"name": "service", "type": "tcp", "target": "203.0.113.1", "port": 8111, "interface": "wan0", "intervalSeconds": 2,
                          "failures": 2, "onDown": ["raise"], "onUp": ["clear"]}]
        c["policies"].insert(0, {"name": "alarmed", "from": "inside", "to": "outside", "destinations": ["alarm"], "action": "reject"})
        next(r for r in c["routes"] if r["destination"] == "0.0.0.0/0").update(monitor="service", backupGateway="203.0.113.9")
    listen("wan", 8111, "monitored")
    service = procs[-1]
    metric = lambda gw: open(f"{tmp}/root/etc/systemd/network/10-ngfw-wan0.network").read().split(f"Gateway={gw}\n")[1].split("[")[0].strip()
    up = lambda: api("GET", "/status/monitors")[0]["up"]
    commit(f)
    wait(lambda: api("GET", "/status/monitors")[0]["tested"], "the first test", 30)
    assert up() and reaches("lan", "198.51.100.8") and metric("203.0.113.1") == "" and metric("203.0.113.9").startswith("Metric=100")
    service.terminate(); service.wait()
    wait(lambda: not up(), "the monitor to go down", 40)
    wait(lambda: not reaches("lan", "198.51.100.8", timeout=1), "the action", 20)
    assert metric("203.0.113.9") == "" and metric("203.0.113.1").startswith("Metric=100")
    listen("wan", 8111, "monitored")
    wait(up, "the monitor to come back", 40)
    wait(lambda: reaches("lan", "198.51.100.8", timeout=1), "the action that clears it", 20)
    assert metric("203.0.113.1") == ""
    def undo(c):
        next(r for r in c["routes"] if r["destination"] == "0.0.0.0/0").update(monitor=None, backupGateway=None)
        c["policies"] = [p for p in c["policies"] if p["name"] != "alarmed"]
        c["monitors"] = c["actions"] = None
    commit(undo)


def t_feed():
    "a downloaded list is used in policies"
    d = tempfile.mkdtemp(dir=tmp)
    open(d + "/list.txt", "w").write("# list\n198.51.100.8 ; note\n2001:db8:bad::/48\n")
    spawn([sys.executable, "-m", "http.server", "8099", "-d", d], "fw", "feed")
    wait(lambda: reaches("fw", "127.0.0.1", 8099), "the web server", 30)
    commit(lambda c: (c["addresses"].append({"name": "list", "type": "feed", "url": "http://127.0.0.1:8099/list.txt"}),
                      c["policies"].insert(0, {"name": "listed", "from": "inside", "to": "outside", "destinations": ["list"], "action": "reject"})))
    wait(lambda: not reaches("lan", "198.51.100.8", timeout=1), "the list", 20)
    st = {o["name"]: o for o in api("GET", "/objects")}
    assert st["list"]["count"] == 2, st
    commit(lambda c: c["policies"].pop(0))


def t_spoof():
    "a sender that belongs to another interface is dropped, unless the interface accepts any"
    sh("nft 'table ip spoof { counter seen { }; chain c { type filter hook input priority 0; ip saddr 192.168.1.77 counter name seen; }; }'", "lan")
    sh("ip addr add 192.168.1.77/32 dev lo", "wan")
    def arrived():
        sh("nft reset counter ip spoof seen", "lan")
        sh("ping -c 2 -i 0.2 -W 1 -I 192.168.1.77 192.168.1.10", "wan", check=False)
        return "packets 0 " not in sh("nft list counter ip spoof seen", "lan").stdout
    wan0 = lambda c: next(i for i in c["interfaces"] if i["name"] == "wan0")
    commit(lambda c: c["policies"].append({"name": "let-in", "from": "outside", "to": "inside", "action": "allow"}))
    try:
        assert pings("wan", "192.168.1.10"), "an honest sender should pass"
        assert not arrived(), "a forged sender got in"
        commit(lambda c: wan0(c).update(anySource=True))
        assert arrived(), "any-source has no effect"
    finally:
        commit(lambda c: (wan0(c).pop("anySource", None), c["policies"].pop()))
        sh("ip addr del 192.168.1.77/32 dev lo", "wan")


def t_users():
    "a policy for a user follows the user's devices, and an unknown device never matches"
    mac = json.loads(sh("ip -j link show trunk", "lan").stdout)[0]["address"]
    def f(c):
        c["users"] += [{"name": "kid"}, {"name": "dad"}]
        c["groups"].append({"name": "children", "members": ["kid"]})
        c["devices"].append({"name": "tablet", "user": "kid", "macs": ["02:00:00:00:00:99"]})
        c["policies"].insert(0, {"name": "bedtime", "from": "inside", "to": "outside", "users": ["children"], "action": "reject", "addSourceTo": "caught"})
        c["addresses"].append({"name": "caught", "type": "dynamic"})
        c["policies"].insert(0, {"name": "dad-only", "from": "inside", "to": "guest", "users": ["dad"], "services": ["http"], "action": "allow"})
    commit(f)
    caught = lambda: next(o for o in api("GET", "/objects") if o["name"] == "caught").get("count", 0)
    assert reaches("lan", "203.0.113.1"), "matched without a known user"
    assert not reaches("lan", "192.168.20.10"), "allowed without a known user"
    assert caught() == 0, "remembered a source that is not a user"
    def dev(c): c["devices"][0]["macs"] = [mac]
    commit(dev)
    assert not reaches("lan", "203.0.113.1") and not reaches("lan", "2001:db8:1::1"), "not matched by hardware address"
    wait(lambda: caught() > 0, "the source of a matched user to be remembered", 30)
    assert any(d.get("user") == "kid" and d.get("device") == "tablet" for d in api("GET", "/status/devices"))
    def moved(c): c["devices"][0].update(user="dad", macs=[], addresses=["192.168.1.10"])
    commit(moved)
    assert reaches("lan", "203.0.113.1") and reaches("lan", "192.168.20.10"), "not matched by IP address"
    def off(c):
        next(u for u in c["users"] if u["name"] == "dad")["disabled"] = True
    commit(off)
    assert not reaches("lan", "192.168.20.10"), "a disabled user still matches"
    def gone(c):
        c["policies"] = [p for p in c["policies"] if not p.get("users")]
    commit(gone)


def t_invalid():
    "an invalid draft is refused and traffic goes on"
    d = edit(lambda c: c["policies"].append({"name": "x", "from": "nowhere", "to": "outside", "action": "allow"}))
    assert [p["path"] for p in d["problems"]] == [["policies", "x", "from"]], d["problems"]
    api("POST", "/config/commit", {"revision": d["revision"]}, want=(422,))
    assert reaches("lan", "203.0.113.1")
    api("DELETE", "/config/draft")


def t_going_back():
    "a change that cuts off management is undone"
    def cut(c):
        next(z for z in c["zones"] if z["name"] == "inside")["access"] = ["ping"]
        next(z for z in c["zones"] if z["name"] == "guest")["access"] = ["ssh"]
    commit(cut, confirmMinutes=1)
    assert not reaches("lan", "192.168.1.1", 443)
    wait(lambda: reaches("lan", "192.168.1.1", 443, timeout=1), "the way back", 75)
    assert api("GET", "/config/draft")["changes"], "the change should stay in the draft"
    api("DELETE", "/config/draft")


def t_existing():
    "clearing connections ends what a new policy forbids"
    s = subprocess.Popen(["ip", "netns", "exec", "wan", sys.executable, "-c",
        "import socket\ns=socket.create_server(('0.0.0.0',7000));c,_=s.accept()\nwhile 1:\n d=c.recv(9)\n if not d: break\n c.sendall(d)"])
    procs.append(s); time.sleep(0.5)
    c = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-uc",
        "import socket,sys\nc=socket.create_connection(('203.0.113.1',7000));c.settimeout(2)\nfor l in sys.stdin:\n c.sendall(b'x')\n try: print(c.recv(1).decode())\n except Exception: print('dead')"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    procs.append(c)
    def say():
        c.stdin.write("\n"); c.stdin.flush(); return c.stdout.readline().strip()
    assert say() == "x"
    commit(lambda cf: next(p for p in cf["policies"] if p["name"] == "inside-to-internet").update(action="deny"))
    assert say() == "x"
    api("DELETE", "/status/connections")
    assert say() == "dead"
    commit(lambda cf: next(p for p in cf["policies"] if p["name"] == "inside-to-internet").update(action="allow"))


def setup_road():
    """A place elsewhere on the internet, for the other end of tunnels."""
    if sh("ip link show road0", "wan", check=False).returncode == 0:
        return
    sh("ip link add road0 netns wan type veth peer name eth0 netns road")
    sh("ip addr add 198.51.100.65/30 dev road0", "wan"); sh("ip link set road0 up", "wan")
    sh("sysctl -qw net.ipv4.ip_forward=1", "wan")
    sh("ip addr add 198.51.100.66/30 dev eth0", "road"); sh("ip link set eth0 up", "road")
    sh("ip addr add 10.60.0.1/32 dev lo", "road")
    sh("ip route add default via 198.51.100.65", "road")
    listen("road", 80, "listen-road")


def named(items, name):
    return next(x for x in items if x["name"] == name)


def vpn_peer(interface, name):
    st = next(s for s in api("GET", "/status/vpn") if s["interface"] == interface)
    assert not st.get("error"), st
    return named(st["peers"], name)


def add_tunnel(c, interface, zone="vpn"):
    c["interfaces"].append(interface)
    if not any(z["name"] == zone for z in c["zones"]):
        c["zones"].append({"name": zone, "interfaces": []})
    named(c["zones"], zone)["interfaces"].append(interface["name"])


def drop_tunnel(c, name):
    c["interfaces"] = [i for i in c["interfaces"] if i["name"] != name]
    for z in c["zones"]:
        z["interfaces"] = [i for i in z["interfaces"] if i != name]


def t_wireguard():
    "a WireGuard client reaches what a policy allows and nothing else"
    setup_road()
    def f(c):
        add_tunnel(c, {"name": "wg0", "type": "wireguard", "mode": "static", "addresses": ["10.8.0.1/24"],
                       "wireguard": {"listenPort": 51820, "publicAddress": "203.0.113.2", "clientNetworks": ["192.168.0.0/16"]}})
        c["policies"].append({"name": "vpn-web", "from": "vpn", "to": "inside", "services": ["http"], "action": "allow"})
    commit(f)
    sh("ip addr add 10.8.0.1/24 dev wg0", "fw"); sh("ip link set wg0 up", "fw")  # what networkd does
    client = api("POST", "/vpn/wg0/clients", {"name": "phone"})
    assert client["address"] == "10.8.0.2/32", client
    conf = f"{tmp}/road0.conf"
    open(conf, "w").write(client["config"])
    sh(f"wg-quick up {conf}", "road")
    assert not reaches("road", "192.168.1.10"), "the client works before the commit"
    commit(lambda c: None)
    wait(lambda: reaches("road", "192.168.1.10"), "the tunnel", 20)
    assert seen_as("road", "192.168.1.10", 80) == "10.8.0.2"
    assert not reaches("road", "192.168.1.10", 8443), "a port without a policy"
    assert not reaches("road", "192.168.1.1", 443), "the firewall itself"
    assert not reaches("lan", "10.8.0.2"), "the way back needs its own policy"
    p = vpn_peer("wg0", "phone")
    assert p["connected"] and p["rxBytes"] and p["endpoint"].startswith("198.51.100.66:"), p
    # Another peer must not disturb this one.
    key = sh("wg genkey | wg pubkey").stdout.strip()
    commit(lambda c: named(c["interfaces"], "wg0")["wireguard"]["peers"].append({"name": "other", "publicKey": key, "networks": ["10.8.0.9/32"]}))
    assert vpn_peer("wg0", "phone")["since"] == p["since"] and reaches("road", "192.168.1.10")
    saved = open(f"{tmp}/state/ngfw.conf").read()
    assert "private-key sealed:" in saved and "preshared-key sealed:" in saved, saved
    commit(lambda c: named(named(c["interfaces"], "wg0")["wireguard"]["peers"], "phone").update(disabled=True))
    assert not reaches("road", "192.168.1.10"), "a disabled peer"
    sh(f"wg-quick down {conf}", "road")
    commit(lambda c: drop_tunnel(c, "wg0"))
    assert sh("ip link show wg0", "fw", check=False).returncode, "the interface is still there"


def charon(ns, directory):
    """Starts strongSwan with its settings in directory."""
    os.makedirs(f"{directory}/run", exist_ok=True)
    os.makedirs(f"{directory}/etc/swanctl/conf.d", exist_ok=True)
    open(f"{directory}/etc/swanctl/swanctl.conf", "w").write("include conf.d/*.conf\n")
    open(f"{directory}/strongswan.conf", "w").write(
        "charon-systemd {\n load_modular = yes\n install_routes = %s\n plugins {\n  include /etc/strongswan.d/charon/*.conf\n  vici { socket = unix://%s/run/charon.vici }\n }\n}\n"
        % ("no" if ns == "fw" else "yes", directory))
    p = spawn(["env", f"STRONGSWAN_CONF={directory}/strongswan.conf", "/usr/sbin/charon-systemd"], ns, f"charon-{ns}")
    wait(lambda: os.path.exists(f"{directory}/run/charon.vici"), "strongSwan", 30)
    return p


def swanctl(ns, directory, *what):
    r = sh(f"env SWANCTL_DIR={directory}/etc/swanctl swanctl {' '.join(what)} --uri unix://{directory}/run/charon.vici", ns, check=False)
    return r.returncode == 0, r.stdout + r.stderr


def xfrm_interface(name):
    number = next(l for l in open(f"{tmp}/root/etc/systemd/network/10-ngfw-{name}.netdev") if l.startswith("InterfaceId=")).split("=")[1].strip()
    sh(f"ip link add {name} type xfrm if_id {number}", "fw"); sh(f"ip link set {name} mtu 1400 up", "fw")


def t_ipsec():
    "an IPsec site and an IPsec user reach what a policy allows and nothing else"
    setup_road()
    root, road = f"{tmp}/root", f"{tmp}/road"
    running = [charon("fw", root), charon("road", road)]
    try:
        # A site, with another firewall that has a plain policy-based tunnel.
        open(f"{road}/etc/swanctl/conf.d/site.conf", "w").write("""
connections { fw { version = 2
 remote_addrs = 203.0.113.2
 proposals = aes256gcm16-prfsha384-ecp384
 local { auth = psk
  id = branch }
 remote { auth = psk }
 children { fw { local_ts = 10.60.0.0/24
  remote_ts = 192.168.1.0/24
  esp_proposals = aes256gcm16-ecp384 } } } }
secrets { ike { secret = "shared \\"secret\\" #1" } }
""")
        ok, out = swanctl("road", road, "--load-all", "--noprompt"); assert ok, out
        def f(c):
            add_tunnel(c, {"name": "branch", "type": "ipsec", "mode": "none", "ipsec": {
                "remoteAddress": "198.51.100.66", "remoteId": "branch", "presharedKey": 'shared "secret" #1',
                "localNetworks": ["192.168.1.0/24"], "remoteNetworks": ["10.60.0.0/24"]}})
        commit(f)
        xfrm_interface("branch"); sh("ip route add 10.60.0.0/24 dev branch", "fw")
        wait(lambda: vpn_peer("branch", "branch")["connected"], "the site", 30)
        assert not reaches("lan", "10.60.0.1"), "a tunnel must not bring its own permission"
        commit(lambda c: c["policies"].append({"name": "to-branch", "from": "inside", "to": "vpn", "action": "allow"}))
        assert seen_as("lan", "10.60.0.1", 80) == "192.168.1.10"
        assert sh("nc -z -w 2 -s 10.60.0.1 192.168.1.10 8443", "road", check=False).returncode, "the branch reaches in without a policy"
        before = vpn_peer("branch", "branch")["since"][:16]
        # A wrong secret ends the tunnel at once, the right one brings it back.
        commit(lambda c: named(c["interfaces"], "branch")["ipsec"].update(presharedKey="something else"))
        assert not vpn_peer("branch", "branch")["connected"] and not reaches("lan", "10.60.0.1")
        commit(lambda c: named(c["interfaces"], "branch")["ipsec"].update(presharedKey='shared "secret" #1'))
        wait(lambda: reaches("lan", "10.60.0.1", timeout=1), "the site to come back", 30)
        commit(lambda c: drop_tunnel(c, "branch"))
        sh("ip link del branch", "fw")
        os.remove(f"{road}/etc/swanctl/conf.d/site.conf")

        # A person, with a user name, a password and an address from the pool.
        def g(c):
            add_tunnel(c, {"name": "people", "type": "ipsec", "mode": "static", "addresses": ["10.9.0.1/24"], "ipsec": {
                "role": "users", "serverName": "203.0.113.2", "addressPool": "10.9.0.0/24", "localNetworks": ["192.168.1.0/24"]}})
            c["policies"].append({"name": "people-web", "from": "vpn", "to": "inside", "services": ["http"], "action": "allow"}) if not any(p["name"] == "vpn-web" for p in c["policies"]) else None
        edit(g)
        client = api("POST", "/vpn/people/clients", {"name": "anna"})
        commit(lambda c: None)
        xfrm_interface("people"); sh("ip addr add 10.9.0.1/24 dev people", "fw")
        os.makedirs(f"{road}/etc/swanctl/x509ca", exist_ok=True)
        c = Unix("ngfw"); c.request("GET", "/api/v1/vpn/ca")
        open(f"{road}/etc/swanctl/x509ca/fw.pem", "wb").write(c.getresponse().read())
        open(f"{road}/etc/swanctl/conf.d/person.conf", "w").write("""
connections { home { version = 2
 remote_addrs = 203.0.113.2
 vips = 0.0.0.0
 local { auth = eap-mschapv2
  id = "%(username)s"
  eap_id = "%(username)s" }
 remote { auth = pubkey
  id = %(server)s }
 children { home { remote_ts = 192.168.1.0/24 } } } }
secrets { eap { id = "%(username)s"
 secret = "%(password)s" } }
""" % client)
        ok, out = swanctl("road", road, "--load-all", "--noprompt"); assert ok, out
        ok, out = swanctl("road", road, "--initiate", "--child", "home", "--timeout", "20"); assert ok, out
        assert seen_as("road", "192.168.1.10", 80) == "10.9.0.2", out
        assert not reaches("road", "192.168.1.10", 8443)
        p = vpn_peer("people", "anna")
        assert p["connected"] and p["addresses"] == ["10.9.0.2"], p
        commit(lambda c: named(c["interfaces"], "people")["ipsec"].update(clients=[]))
        assert seen_as("road", "192.168.1.10", 80) != "10.9.0.2", "a removed client is still connected"
        ok, out = swanctl("road", road, "--initiate", "--child", "home", "--timeout", "10"); assert not ok, "a removed client can sign in"
        commit(lambda c: drop_tunnel(c, "people"))
        sh("ip link del people", "fw")
    finally:
        # Other tests cannot commit when a tunnel is left without its service.
        if any(i["name"] in ("branch", "people") for i in api("GET", "/config/draft")["config"]["interfaces"]):
            commit(lambda c: (drop_tunnel(c, "branch"), drop_tunnel(c, "people")))
        for p in running:
            p.terminate()


def tailscale_api(directory, method, path):
    c = http.client.HTTPConnection("local-tailscaled.sock", timeout=10)
    c.sock = socket.socket(socket.AF_UNIX); c.sock.settimeout(10); c.sock.connect(f"{directory}/tailscaled.sock")
    c.request(method, "/localapi/v0/" + path)
    r = c.getresponse(); data = r.read()
    assert r.status < 300, (path, r.status, data)
    return json.loads(data) if data else None


def tailscaled(ns, interface, config, directory):
    """Starts the service like the unit does."""
    os.makedirs(directory, exist_ok=True)
    p = spawn([f"{bins}/tailscaled", "--no-logs-no-support", f"--tun={interface}", "--port=41641", f"--config={config}",
               f"--statedir={directory}/state", f"--socket={directory}/tailscaled.sock"], ns, f"tailscaled-{ns}")
    wait(lambda: os.path.exists(f"{directory}/tailscaled.sock"), "tailscaled", 30)
    return p


def t_tailscale():
    "a Tailscale device reaches what a policy allows and nothing else"
    setup_road()
    control = "http://198.51.100.65:8090"
    running = [spawn([f"{bins}/testcontrol", "198.51.100.65:8090"], "wan", "testcontrol")]
    sign_in = lambda url: sh(f"{sys.executable} -c 'import urllib.request as u; print(u.urlopen(\"{url}\").read().decode())'", "wan").stdout
    try:
        def f(c):
            add_tunnel(c, {"name": "ts0", "type": "tailscale", "mode": "none", "tailscale": {"serverUrl": control, "networks": ["192.168.1.0/24"]}}, "tailnet")
            c["policies"].append({"name": "tailnet-web", "from": "tailnet", "to": "inside", "services": ["http"], "action": "allow"})
        commit(f)
        running.append(tailscaled("fw", "ts0", f"{tmp}/root/etc/ngfw/generated/tailscale.json", f"{tmp}/root/run/ngfw-tailscale"))
        status = lambda: next(s for s in api("GET", "/status/vpn") if s["interface"] == "ts0")
        url = wait(lambda: status().get("loginUrl"), "the address to sign in", 60)
        assert "not signed in" in status()["error"], status()
        assert "true" in sign_in(url)
        wait(lambda: status().get("addresses") and not status().get("error"), "the firewall to join", 30)

        # A device somewhere else, which accepts the networks of others.
        road = f"{tmp}/road-tailscale"
        json.dump({"Version": "alpha0", "Hostname": "phone", "ServerURL": control, "acceptRoutes": True, "acceptDNS": False}, open(f"{tmp}/phone.json", "w"))
        running.append(tailscaled("road", "ts0", f"{tmp}/phone.json", road))
        wait(lambda: tailscale_api(road, "GET", "status")["BackendState"] == "NeedsLogin", "the device", 30)
        tailscale_api(road, "POST", "login-interactive")
        sign_in(wait(lambda: tailscale_api(road, "GET", "status")["AuthURL"], "the sign-in of the device", 30))
        wait(lambda: reaches("road", "192.168.1.10"), "the tunnel", 60)
        phone = tailscale_api(road, "GET", "status")["Self"]["TailscaleIPs"][0]
        assert seen_as("road", "192.168.1.10", 80) == phone, "the address of the device is hidden"
        assert not reaches("road", "192.168.1.10", 8443), "a port without a policy"
        assert not reaches("road", "192.168.1.1", 443) and not reaches("road", status()["addresses"][0], 443), "the firewall itself"
        assert not reaches("lan", phone), "the way back needs its own policy"
        p = named(status()["peers"], "phone")
        assert p["connected"] and p["endpoint"].startswith("198.51.100.66:") and p["rxBytes"], p
        assert "tailscale" not in sh("nft list ruleset", "fw").stdout.lower().replace("tailnet", ""), "tailscaled changed the rules"
        commit(lambda c: drop_tunnel(c, "ts0"))
        assert not any(s["interface"] == "ts0" for s in api("GET", "/status/vpn"))
    finally:
        for p in running:
            p.terminate()


def t_cloudflared():
    "the Cloudflare Tunnel program reaches Cloudflare and services only through policies"
    ns, inner = "ngfw-cloudflared", "10.255.77.2"
    token = base64.b64encode(json.dumps({"a": "1" * 32, "t": "11111111-2222-3333-4444-555555555555", "s": base64.b64encode(b"x" * 32).decode()}).encode()).decode()
    listen("wan", 7844, "cloudflare")
    def f(c):
        add_tunnel(c, {"name": "cf0", "type": "cloudflared", "mode": "static", "addresses": ["10.255.77.1/30"], "cloudflared": {"token": token}}, "cloudflare")
        named(c["zones"], "cloudflare")["access"] = ["dns"]
    commit(f)
    # What the service manager and networkd do.
    env = " ".join(l.strip() for l in open(f"{tmp}/root/etc/ngfw/generated/cloudflared.env") if not l.startswith("#"))
    net = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../packaging/files/cloudflared-net")
    sh(f"nsenter --net=/run/netns/fw env {env} {net} up"); sh("ip addr add 10.255.77.1/30 dev cf0", "fw")
    status = lambda: next(s for s in api("GET", "/status/vpn") if s["interface"] == "cf0")
    assert "does not answer" in status()["error"], status()
    file = f"{tmp}/root/etc/ngfw/generated/cloudflared.token"
    dns = f"{tmp}/root/etc/ngfw/generated/cloudflared.resolv"
    p = spawn(["sh", "-c", f'mount --bind {dns} /etc/resolv.conf && exec "$@"', "sh", f"{bins}/cloudflared", "tunnel", "--no-autoupdate", "--metrics", f"{inner}:20241", "--edge", "203.0.113.1:7844", "--protocol", "http2", "run", "--token-file", file], ns, "cloudflared")
    try:
        wait(lambda: "Not connected" in status()["error"], "its state", 60)
        assert not reaches(ns, "203.0.113.1", 7844) and not reaches(ns, "192.168.1.10"), "it gets out without a policy"
        if not reaches("fw", "10.255.77.1", 53):  # only another test starts dnsmasq
            listen("fw", 53, "dns")
            wait(lambda: reaches("fw", "10.255.77.1", 53), "a DNS server")
        assert reaches(ns, "10.255.77.1", 53), "no DNS"
        assert not reaches(ns, "10.255.77.1", 443), "the firewall itself"
        commit(lambda c: c["policies"].extend([
            {"name": "cloudflare-out", "from": "cloudflare", "to": "outside", "action": "allow"},
            {"name": "cloudflare-web", "from": "cloudflare", "to": "inside", "services": ["http"], "action": "allow"},
            {"name": "to-cloudflare", "from": "inside", "to": "cloudflare", "action": "allow"}]))
        assert reaches(ns, "203.0.113.1", 7844), "it cannot get to Cloudflare"
        assert seen_as(ns, "192.168.1.10", 80) == inner and not reaches(ns, "192.168.1.10", 8443)
        assert not reaches("lan", inner, 20241), "others can ask for its state"
        commit(lambda c: drop_tunnel(c, "cf0"))
    finally:
        p.terminate()
        sh(f"nsenter --net=/run/netns/fw {net} down")
    assert sh("ip link show cf0", "fw", check=False).returncode, "the interface is still there"


def offloaded(client, target):
    """Sends traffic and waits until the connection is in the flow table."""
    spawn(["iperf3", "-s", "-1", "-p", "5201"], "wan", "iperf-server")
    wait(lambda: ":5201" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
    p = spawn(["iperf3", "-c", target, "-t", "8"], client, "iperf-client")
    seen = ""
    while p.poll() is None and "OFFLOAD" not in seen:
        seen = sh("conntrack -L -p tcp --dport 5201", "fw").stdout or seen
        time.sleep(0.2)
    code = p.wait()
    assert "OFFLOAD" in seen, seen or "no connection"
    assert code == 0, "iperf3 failed"


def t_ips():
    "policies find attacks or stop them, name themselves in the log, and act as chosen without the engine"
    run, rules = f"{tmp}/root/run/ngfw/ips", f"{tmp}/root/var/cache/ngfw/ips"
    attack, minor, skip_ = (f'alert http any any -> any any (msg:"TEST {n}"; flow:established,to_server; http.uri; content:"/{n}"; {x} sid:{i}; rev:1;)\n'
                            for i, n, x in ((9000001, "attack", "metadata:signature_severity Major;"), (9000002, "minor", "metadata:signature_severity Minor;"),
                                            (9000003, "skip", "bypass; noalert;")))
    d = tempfile.mkdtemp(dir=tmp)
    open(d + "/test.rules", "w").write(attack + minor + skip_)
    spawn([sys.executable, "-m", "http.server", "8098", "-d", d], "fw", "signatures")
    web = ("import http.server,time\nclass H(http.server.BaseHTTPRequestHandler):\n protocol_version='HTTP/1.1'\n def do_GET(self):\n  self.send_response(200)\n"
           "  self.send_header('Content-Length','2'); self.end_headers(); self.wfile.write(b'ok')\n def log_message(*a): pass\n"
           "http.server.ThreadingHTTPServer(('0.0.0.0',8088),H).serve_forever()\n")
    spawn([sys.executable, "-c", web], "wan", "web")
    wait(lambda: reaches("fw", "127.0.0.1", 8098) and reaches("fw", "203.0.113.1", 8088), "the web servers", 30)
    def f(c):
        c["ips"] = {"enabled": True, "onFailure": "deny", "sources": [{"name": "test", "url": "http://127.0.0.1:8098/test.rules"}]}
        c["addresses"] += [{"name": "seven", "type": "static", "values": ["198.51.100.7"]}, {"name": "eight", "type": "static", "values": ["198.51.100.8"]}]
        c["policies"][:0] = [{"name": "stop", "from": "inside", "to": "outside", "destinations": ["seven"], "action": "allow", "ips": "block"},
                             {"name": "look", "from": "inside", "to": "outside", "destinations": ["eight"], "action": "allow", "ips": "detect"}]
    seven, eight = "198.51.100.7", "198.51.100.8"
    get = lambda a, path, t=3: sh(f"curl -s -m {t} http://{a}:8088{path}", "lan", check=False).stdout == "ok"
    log = lambda **q: api("GET", "/events?" + "&".join(f"{k}={v}" for k, v in q.items()))
    commit(f)
    assert not get(seven, "/"), "without the engine, a policy that denies on failure let traffic pass"
    assert get(eight, "/"), "without the engine, detection stopped traffic"

    engines = {}
    def engine(mode):
        conf = open(f"{tmp}/root/etc/ngfw/generated/ips-{mode}.yaml").read().replace("/run/ngfw/ips", run).replace("/var/cache/ngfw/ips", rules)
        open(f"{tmp}/ips-{mode}.yaml", "w").write(conf)
        first = 100 if mode == "block" else 200
        n = min(os.cpu_count(), 32)
        engines[mode] = spawn(["suricata", "-c", f"{tmp}/ips-{mode}.yaml", "-q", f"{first}:{first + n - 1}" if n > 1 else str(first), "--runmode", "workers"], "fw", f"suricata-{mode}")
    state = lambda: {e["mode"]: e for e in api("GET", "/status/ips")["engines"]}
    wait(lambda: os.path.exists(rules + "/block.rules"), "the signatures", 30)
    engine("block"); engine("detect")
    wait(lambda: all(e["running"] and e["signatures"] == 3 for e in state().values()), "the engines", 90)
    assert state()["block"]["blocking"] == 1 and state()["detect"]["blocking"] == 0, state()

    assert get(seven, "/") and get(eight, "/")
    assert not get(seven, "/attack"), "the attack got through"
    assert get(eight, "/attack") and get(seven, "/minor")
    found = lambda: {(e["policy"], e["action"], e["signature"], e.get("in"), e.get("out")) for e in log(kind="ips") if "policy" in e}
    want = {("stop", "block", "TEST attack", "lan0", "wan0"), ("look", "alert", "TEST attack", "lan0", "wan0"), ("stop", "alert", "TEST minor", "lan0", "wan0")}
    try:
        wait(lambda: found() == want, "the alerts")
    except RuntimeError:
        raise RuntimeError(f"wrong alerts: {found()} in {log(limit=20)}")
    e = log(kind="ips", search="stop")[-1]
    assert e["severity"] == "major" and e["source"] == "192.168.1.10" and e["destination"] == seven and e["application"] == "http", e
    assert log(after=max(x["id"] for x in log())) == []

    # A connection that the engine is done with goes to the fast path.
    s = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-uc",
        f"import http.client,sys\nc=http.client.HTTPConnection('{seven}',8088,timeout=3)\nfor l in sys.stdin:\n try:\n  c.auto_open=c.sock is None and not hasattr(c,'used'); c.used=1; c.request('GET',l.strip()); print(c.getresponse().read().decode())\n except Exception as e: print('dead')"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    procs.append(s)
    def say(path):
        s.stdin.write(path + "\n"); s.stdin.flush(); return s.stdout.readline().strip()
    assert say("/") == "ok"
    # It is inspected, also after a new engine took over.
    engines["block"].kill(); engines["block"].wait()
    assert not get(seven, "/", 2), "traffic passed while the engine was down"
    engine("block")
    wait(lambda: state()["block"]["running"], "the engine to return", 90)
    assert say("/") == "ok", "a connection did not survive a restart of the engine"
    api("DELETE", "/status/connections")
    assert say("/") == "ok"
    assert say("/skip") == "ok"
    marks = lambda: sh(f"conntrack -L -p tcp --dst {seven}", "fw").stdout
    if fast:
        for _ in range(3): say("/")
        assert "OFFLOAD" in marks(), marks()

    def off(c):
        next(p for p in c["policies"] if p["name"] == "stop").update(action="deny", ips=None)
    commit(off)
    api("DELETE", "/status/connections")
    assert say("/") == "dead", "an inspected connection went on after its policy forbade it"
    def on(c):
        next(p for p in c["policies"] if p["name"] == "stop").update(action="allow", ips="block")
        c["ips"]["onFailure"] = "allow"
    commit(on)
    engines["block"].kill(); engines["block"].wait()
    assert get(seven, "/attack"), "without the engine, a policy that allows on failure stopped traffic"
    engine("block")
    wait(lambda: state()["block"]["running"], "the engine to return", 90)
    wait(lambda: not get(seven, "/attack"), "attacks to be stopped again", 20)
    assert get(seven, "/")

    # Alerts still arrive after the control service started again.
    global fwd
    fwd.terminate(); fwd.wait()
    fwd = start(fast)
    wait(lambda: os.path.exists(f"{tmp}/run/api.sock") and ready(), "restart")
    last = log()[0]["id"]
    wait(lambda: not get(seven, "/attack") and log(kind="ips", after=last), "alerts after a restart", 30)

    # Without a policy that inspects, everything is off.
    def undo(c):
        c["policies"] = [p for p in c["policies"] if p["name"] not in ("stop", "look")]
        c["addresses"] = [a for a in c["addresses"] if a["name"] not in ("seven", "eight")]
        c["ips"] = None
    commit(undo)
    assert api("GET", "/status/ips")["engines"] == [] and not os.path.exists(f"{tmp}/root/etc/ngfw/generated/ips-block.yaml")
    for e in engines.values(): e.terminate()


def t_decrypt():
    "chosen policies look into encrypted connections, exceptions stay untouched, and the log tells which is which"
    run, rules, d = f"{tmp}/root/run/ngfw/ips", f"{tmp}/root/var/cache/ngfw/ips", tempfile.mkdtemp(dir=tmp)
    real, ours, seven, eight, six = f"{d}/real.pem", f"{d}/ours.pem", "198.51.100.7", "198.51.100.8", "2001:db8:1::1"
    open(d + "/test.rules", "w").write('alert http any any -> any any (msg:"TEST hidden"; flow:established,to_server; http.uri; content:"/attack"; metadata:signature_severity Major; sid:9000011; rev:1;)\n')
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=real -keyout {d}/ca.key -out {real}")
    sh(f"openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=site.test -keyout {d}/site.key -out {d}/site.csr")
    open(d + "/ext", "w").write("subjectAltName=DNS:site.test,DNS:private.test")
    sh(f"openssl x509 -req -in {d}/site.csr -CA {real} -CAkey {d}/ca.key -CAcreateserial -days 2 -extfile {d}/ext -out {d}/site.pem")
    web = ("import http.server,socket,ssl\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(self):\n  b=self.client_address[0].replace('::ffff:','').encode()\n  self.send_response(200)\n"
           "  self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)\n def log_message(*a): pass\n"
           "class S(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6\n"
           f"s=S(('::',443),H)\nc=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('{d}/site.pem','{d}/site.key')\ns.socket=c.wrap_socket(s.socket,server_side=True,do_handshake_on_connect=False)\ns.serve_forever()\n")
    mine = [spawn([sys.executable, "-c", web], "wan", "secure-web"), spawn([sys.executable, "-m", "http.server", "8097", "-d", d], "fw", "signatures")]
    listen("wan", 8443, "speaks-first")
    mine.append(procs[-1])
    wait(lambda: reaches("fw", "127.0.0.1", 8097) and reaches("fw", seven, 443) and reaches("fw", seven, 8443), "the web servers", 30)
    policy = {"from": "inside", "to": "outside", "action": "allow", "ips": "block", "decrypt": True, "log": True}
    def f(c):
        c["ips"] = {"enabled": True, "sources": [{"name": "test", "url": "http://127.0.0.1:8097/test.rules"}]}
        c["decryption"] = {"enabled": True, "exceptHosts": ["private.test"]}
        c["addresses"] += [{"name": "eight", "type": "static", "values": [eight]}, {"name": "me", "type": "static", "values": ["192.168.1.10"]}]
        c["policies"][:0] = [{"name": "plain", "from": "inside", "to": "outside", "destinations": ["eight"], "action": "allow"}, {**policy, "name": "open"}]
    commit(f)
    os.makedirs(f"{tmp}/root/run/ngfw-decrypt", exist_ok=True)
    mine.append(spawn(["env", f"SSL_CERT_FILE={real}", f"{bins}/ngfw-decrypt", "-config", f"{tmp}/root/etc/ngfw/generated/decrypt.json",
                       "-authority", f"{tmp}/state/decryption/authority.pem", "-socket", f"{tmp}/root/run/ngfw-decrypt/control.sock"], "fw", "decrypt"))
    proxy = mine[-1]
    wait(lambda: api("GET", "/status/decryption")["running"], "the proxy", 30)
    sh(f"curl -sf --unix-socket {tmp}/run/api.sock -o {ours} http://ngfw/api/v1/decryption/authority/pem")
    conf = open(f"{tmp}/root/etc/ngfw/generated/ips-block.yaml").read().replace("/run/ngfw/ips", run).replace("/var/cache/ngfw/ips", rules)
    open(f"{tmp}/ips-decrypt.yaml", "w").write(conf)
    wait(lambda: os.path.exists(rules + "/block.rules") and "9000011" in open(rules + "/block.rules").read(), "the signatures", 30)
    n = min(os.cpu_count(), 32)
    mine.append(spawn(["suricata", "-c", f"{tmp}/ips-decrypt.yaml", "-q", f"100:{100 + n - 1}" if n > 1 else "100", "--runmode", "workers"], "fw", "suricata-block"))
    wait(lambda: (e := api("GET", "/status/ips")["engines"]) and e[0]["running"] and e[0]["signatures"] == 1, "the engine", 90)

    def get(trust, path="/", host="site.test", a=seven, ns="lan", more=""):
        at = f"[{a}]" if ":" in a else a
        return sh(f"curl -s -m 5 {more} --cacert {trust} --resolve {host}:443:{at} https://{host}{path}", ns, check=False).stdout
    log = lambda **q: api("GET", "/events?" + "&".join(f"{k}={v}" for k, v in q.items()))
    def last(result):
        return wait(lambda: next((e for e in log(kind="policy", search="open") if e.get("decryption") == result), None), f"a log entry that says {result}")
    try:
        assert get(ours) == "203.0.113.2", "not decrypted, or not passed on"
        assert get(real) == "", "the client got the certificate of the server"
        api("DELETE", "/status/decryption/learned")
        e = last("decrypted")
        assert (e["policy"], e["in"], e["out"], e["source"], e["destination"], e["serverName"]) == ("open", "lan0", "wan0", "192.168.1.10", seven, "site.test"), e
        assert get(ours, "/attack") == "", "an attack inside an encrypted connection got through"
        e = wait(lambda: log(kind="ips", search="hidden"), "the alert")[0]
        assert (e["policy"], e["action"], e["source"], e["destination"], e["destinationPort"], e.get("decryption"), e.get("in"), e.get("out")) == ("open", "block", "192.168.1.10", seven, 443, "decrypted", "lan0", "wan0"), e
        assert get(ours, a=six) != "" and get(ours, "/attack", a=six) == "", "IPv6"
        # Much more than fits in a packet, both ways, while the engine looks.
        assert len(set(get(ours, more="-H 'X: " + "a" * 30000 + "'") for _ in range(5))) == 1

        # What is not to be decrypted, or by another policy.
        assert get(real, "/attack", host="private.test") == "203.0.113.2"
        assert last("passed")["serverName"] == "private.test"
        assert get(real, a=eight) == "203.0.113.2", "a policy that comes first was ignored"
        assert seen_as("lan", "203.0.113.1", 80) == "203.0.113.2"
        assert sh("nc -w 6 203.0.113.1 8443", "lan", check=False).stdout.endswith("203.0.113.2"), "a server that speaks first"
        assert not any(reaches(ns, a, p, timeout=1) for ns, a in (("lan", "192.168.1.1"), ("wan", "203.0.113.2")) for p in (28001, 28002, 28003)), "the proxy is open to everyone"

        # An app that does not accept the certificate is left alone from then on.
        assert get(real) == "" and get(real) == "203.0.113.2"
        assert [(x["source"], x["host"]) for x in api("GET", "/status/decryption")["learned"]] == [("192.168.1.10", "site.test")]
        api("DELETE", "/status/decryption/learned")
        assert get(ours) == "203.0.113.2"

        # Browsers use QUIC unless it is refused.
        code = "import socket; s=socket.socket(2,2); s.settimeout(2); s.connect(('%s',443)); s.send(b'x')\ntry: s.recv(1)\nexcept ConnectionRefusedError: print('refused')\nexcept TimeoutError: print('silence')"
        udp = lambda a: sh(f'{sys.executable} -c "{code % a}"', "lan").stdout.strip()
        assert udp(seven) == "refused"

        commit(lambda c: c["decryption"].update(exceptAddresses=["me"], exceptHosts=[]))
        proxy.send_signal(signal.SIGHUP)
        assert get(real) == "203.0.113.2", "an exception for a device was ignored"
        commit(lambda c: c["decryption"].update(enabled=False, exceptAddresses=[]))
        assert get(real) == "203.0.113.2" and get(real, "/attack") == "203.0.113.2"
        assert not api("GET", "/status/decryption")["running"] and not os.path.exists(f"{tmp}/root/etc/ngfw/generated/decrypt.json")
    finally:
        for p in mine: p.terminate()
        for p in mine: p.wait()
    assert "5310" not in sh("ip rule", "fw").stdout, "the proxy left its routes"
    def undo(c):
        c["policies"] = [p for p in c["policies"] if p["name"] not in ("plain", "open")]
        c["addresses"] = [a for a in c["addresses"] if a["name"] not in ("eight", "me")]
        c["ips"] = c["decryption"] = None
    commit(undo)


def t_fast():
    "allowed connections move to the fast path, also from a VLAN"
    for ns, port in (("lan", 5201), ("guest", 80)):
        if port == 80:
            commit(lambda c: next(p for p in c["policies"] if p["name"] == "guest-web").update(services=[]))
        offloaded(ns, "203.0.113.1")


def t_pppoe():
    "an internet connection over PPPoE passes traffic on the fast path"
    sh("ip link add isp0 netns fw type veth peer name dsl netns wan")
    sh("ip link set isp0 up", "fw"); sh("ip link set dsl up", "wan")
    os.makedirs("/etc/ppp", exist_ok=True)
    secret = '"me@isp" * "p\\"a ss" *\n'
    open("/etc/ppp/chap-secrets", "a").write(secret)
    open(f"{tmp}/pppoe-options", "w").write("require-chap\nlcp-echo-interval 10\nlcp-echo-failure 3\nnodefaultroute\n")
    spawn(["pppoe-server", "-F", "-I", "dsl", "-L", "100.64.0.1", "-R", "100.64.0.2", "-O", f"{tmp}/pppoe-options"], "wan", "pppoe-server")
    def f(c):
        c["interfaces"] += [{"name": "isp0", "type": "ethernet", "mode": "none"},
                            {"name": "dsl", "type": "pppoe", "parent": "isp0", "mode": "none", "username": "me@isp", "password": 'p"a ss'}]
        next(z for z in c["zones"] if z["name"] == "outside")["interfaces"].append("dsl")
    commit(f)
    os.makedirs("/etc/ppp/peers", exist_ok=True)
    peer = "/etc/ppp/peers/ngfw-dsl"
    shutil.copy(f"{tmp}/root{peer}", peer)
    sh("ip route del default", "fw")
    spawn(["pppd", "call", "ngfw-dsl", "nodetach"], "fw", "pppd")
    try:
        wait(lambda: "100.64.0.1" in sh("ip addr show dsl", "fw", check=False).stdout, "PPPoE", 30)
        sh("ip route add 198.51.100.0/24 dev dsl", "fw", check=False)
        wait(lambda: pings("lan", "100.64.0.1"), "traffic")
        offloaded("lan", "100.64.0.1")
    finally:
        os.remove(peer)
        s = open("/etc/ppp/chap-secrets").read().replace(secret, "")
        open("/etc/ppp/chap-secrets", "w").write(s)


def fetch(ns, url, host, connect, headers={}):
    """Gets url from connect. Returns status, headers and body, or the error."""
    code = """if 1:
        import http.client, json, socket, ssl, sys
        url, host, connect, headers, roots = json.loads(sys.argv[1])
        scheme, rest = url.split("://"); port, path = rest.split("/", 1)
        s = socket.create_connection((connect, int(port)), 5); s.settimeout(5)
        try:
            if scheme == "https":
                s = ssl.create_default_context(cafile=roots).wrap_socket(s, server_hostname=host)
            c = http.client.HTTPConnection(host); c.sock = s
            c.request("GET", "/" + path, headers=headers); r = c.getresponse()
            print(json.dumps([r.status, dict(r.getheaders()), r.read().decode()]))
        except (OSError, http.client.HTTPException) as e:
            print(json.dumps([0, {}, repr(e)]))"""
    r = subprocess.run(["ip", "netns", "exec", ns, sys.executable, "-c", code, json.dumps([url, host, connect, headers, f"{tmp}/roots.pem"])], capture_output=True, text=True, timeout=20)
    return json.loads(r.stdout) if r.stdout else [0, {}, r.stderr[-200:]]


def web_server(ns, port, name):
    code = (
        "import http.server, json\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self):\n"
        f"  b = json.dumps({{'server': '{name}', 'path': self.path, 'headers': dict(self.headers)}}).encode()\n"
        "  self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
        f"http.server.ThreadingHTTPServer(('', {port}), H).serve_forever()\n"
    )
    return spawn([sys.executable, "-c", code], ns, f"web-{name}")


def start_pebble():
    """Runs a certificate authority on the outside that ngfwd trusts."""
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=pebble -addext subjectAltName=IP:203.0.113.1 -keyout {tmp}/pebble.key -out {tmp}/pebble.pem")
    json.dump({"pebble": {"listenAddress": "203.0.113.1:14000", "managementListenAddress": "203.0.113.1:15000", "certificate": f"{tmp}/pebble.pem", "privateKey": f"{tmp}/pebble.key",
                          "httpPort": 80, "tlsPort": 443, "ocspResponderURL": "", "externalAccountBindingRequired": False}}, open(f"{tmp}/pebble.json", "w"))
    os.environ.update(SSL_CERT_FILE=f"{tmp}/pebble.pem", PEBBLE_VA_NOSLEEP="1", PEBBLE_AUTHZREUSE="0")
    os.makedirs("/etc/netns/wan", exist_ok=True)
    open("/etc/netns/wan/hosts", "w").write("203.0.113.2 www.example.test app.example.test\n")


def start_proxy():
    """Runs the proxy the way its unit does, with the generated file."""
    d = f"{tmp}/proxy"
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(f"{tmp}/root/etc/ngfw/generated", d)
    os.makedirs("/run/ngfw-proxy", exist_ok=True)
    cfg = open(f"{d}/haproxy.cfg").read().replace("/etc/ngfw/generated", d).replace("/var/lib/ngfw/certificates", f"{tmp}/state/certificates")
    open(f"{d}/haproxy.cfg", "w").write(cfg)
    ports = [w.split(":::")[1].split()[0] for w in cfg.splitlines() if "bind :::" in w]
    p = spawn(["haproxy", "-W", "-f", f"{d}/haproxy.cfg"], "fw", "haproxy")
    wait(lambda: all(f":{n} " in sh("ss -ltn", "fw").stdout for n in ports), "the proxy")
    return p, ports


def t_published():
    "certificates arrive and published services answer only whom they should"
    global fwd
    spawn([args.pebble, "-config", f"{tmp}/pebble.json", "-strict"], "wan", "pebble")
    wait(lambda: reaches("wan", "203.0.113.1", 15000), "pebble")
    sh(f"{sys.executable} -c \"import ssl,urllib.request as u; open('{tmp}/roots.pem','wb').write(u.urlopen('https://203.0.113.1:15000/roots/0',context=ssl._create_unverified_context()).read())\"", "wan")
    one, two = web_server("lan", 8081, "one"), web_server("lan", 8082, "two")
    state = lambda n: next(x for x in api("GET", "/certificates") if x["name"] == n)

    # Without a published service the firewall itself answers the authority.
    def certificate(c):
        c["acme"] = {"directory": "https://203.0.113.1:14000/dir", "acceptTerms": True}
        c["certificates"] = [{"name": "www", "domains": ["www.example.test"], "challenge": "http", "zone": "outside"}]
    commit(certificate)
    wait(lambda: state("www")["state"] == "valid" and "Pebble" in state("www").get("issuer", ""), "the first certificate", 30)

    def publish(c):
        c["addresses"] += [{"name": "guests", "type": "dynamic"}, {"name": "pool", "type": "dynamic"}]
        c["certificates"].append({"name": "app", "domains": ["app.example.test"], "challenge": "http", "zone": "outside"})
        servers = [{"name": "one", "address": "192.168.1.10", "port": 8081}, {"name": "two", "address": "192.168.1.10", "port": 8082}]
        base = {"mode": "https", "port": 443, "servers": servers}
        c["publishedServices"] = [
            {**base, "name": "www", "from": ["outside", "inside"], "certificate": "www", "hostNames": ["www.example.test"], "redirectHttp": True, "healthSeconds": 1, "healthPath": "/health", "balance": "round-robin"},
            {**base, "name": "app", "from": ["outside"], "certificate": "app", "hostNames": ["app.example.test"], "sources": ["guests"]},
            {**base, "name": "private", "from": ["inside"], "mode": "http", "port": 8088, "servers": servers[:1]},
            {**base, "name": "raw", "from": ["outside"], "mode": "tcp", "port": 2525, "sources": ["guests"], "servers": [{"name": "pool", "address": "pool", "port": 80}]},
        ]
    api_draft = edit(publish)
    assert not api_draft["problems"], api_draft["problems"]
    api("POST", "/config/commit", {"revision": api_draft["revision"]})
    proxy, ports = start_proxy()
    try:
        # Now port 80 belongs to the proxy, which passes the authority on.
        api("POST", "/certificates/app/renew", want=(202,))
        wait(lambda: state("app")["state"] == "valid", "a certificate through the proxy", 30)
        proxy.terminate(); proxy.wait()
        api("POST", "/objects/pool/entries", {"add": ["192.168.1.10"]})
        proxy, ports = start_proxy()

        status, _, body = fetch("wan", "https://443/x?y=1", "www.example.test", "203.0.113.2", {"X-Forwarded-For": "6.6.6.6"})
        assert status == 200, (status, body)
        got = json.loads(body)
        h = {k.lower(): v for k, v in got["headers"].items()}
        assert got["path"] == "/x?y=1" and h["host"] == "www.example.test" and h["x-forwarded-for"] == "203.0.113.1" and h["x-forwarded-proto"] == "https", got
        status, headers, _ = fetch("wan", "http://80/a?b", "www.example.test", "203.0.113.2")
        assert status == 301 and {k.lower(): v for k, v in headers.items()}["location"] == "https://www.example.test/a?b", (status, headers)
        assert fetch("wan", "https://443/", "other.example.test", "203.0.113.2")[0] == 0, "an unknown name was served"

        # Inside, the same name works, and the web interface stays where it was.
        assert fetch("lan", "https://443/", "www.example.test", "203.0.113.2")[0] == 200
        assert "self-signed" in fetch("lan", "https://443/", "www.example.test", "192.168.1.1")[2], "the web interface is gone"

        # Zones and address objects decide.
        assert fetch("lan", "http://8088/", "any", "192.168.1.1")[0] == 200
        assert not reaches("wan", "203.0.113.2", 8088) and not reaches("guest", "192.168.20.1", 8088)
        assert not any(reaches("wan", "203.0.113.2", p, timeout=1) for p in ports), "a private port is open"
        assert fetch("wan", "https://443/", "app.example.test", "203.0.113.2")[0] == 403
        assert not reaches("wan", "203.0.113.2", 2525, timeout=1)
        api("POST", "/objects/guests/entries", {"add": ["203.0.113.1"]})
        proxy.terminate(); proxy.wait(); proxy, _ = start_proxy()
        assert fetch("wan", "https://443/", "app.example.test", "203.0.113.2")[0] == 200
        assert seen_as("wan", "203.0.113.2", 2525) == "192.168.1.1", "tcp is not passed on"

        # A server that fails is left out.
        seen = lambda: {json.loads(fetch("wan", "https://443/", "www.example.test", "203.0.113.2")[2])["server"] for _ in range(4)}
        assert seen() == {"one", "two"}
        two.terminate()
        servers = lambda: {x["name"]: x["state"] for p in api("GET", "/status/published") if p["name"] == "www" for x in p["servers"]}
        wait(lambda: servers() == {"one": "up", "two": "down"}, "the health check")
        assert seen() == {"one"}
        st = next(p for p in api("GET", "/status/published") if p["name"] == "www")
        assert st["up"] and st["totalConnections"] > 5 and st["bytesOut"] > 0, st
    finally:
        proxy.terminate(); proxy.wait(); one.terminate()

    commit(lambda c: (c.pop("publishedServices"), c.pop("certificates")))
    assert not os.path.exists(f"{tmp}/root/etc/ngfw/generated/haproxy.cfg")
    assert not reaches("wan", "203.0.113.2", 80, timeout=1)


def measure(what, streams=(1, 8), seconds=5):
    row = [what]
    for n in streams:
        spawn(["iperf3", "-s", "-1", "-p", "5201"], "wan", "iperf-server")
        wait(lambda: ":5201" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
        r = json.loads(sh(f"iperf3 -c 203.0.113.1 -t {seconds} -P {n} -J", "lan", timeout=60).stdout)
        row.append(f"{r['end']['sum_received']['bits_per_second'] / 1e9:.2f}")
    print("| " + " | ".join(row) + " |", flush=True)


def speed():
    """Prints a table with the speed of each path in Gbit/s."""
    global fwd
    print("| Path | 1 connection | 8 connections |\n| --- | --- | --- |")
    measure("Fast path")
    fwd.terminate(); fwd.wait()
    fwd = start(False)
    wait(ready, "ngfwd", 60)
    measure("Rules for every packet")
    # A trial of the inspected path: all forwarded traffic goes to Suricata.
    n = os.cpu_count()
    conf = "/etc/suricata/suricata.yaml"
    os.makedirs(f"{tmp}/suricata", exist_ok=True)
    spawn(["suricata", "-c", conf, "-S", args.rules, "-l", f"{tmp}/suricata", "--runmode", "workers"] + [x for q in range(n) for x in ("-q", str(q))], "fw", "suricata")
    log = f"{tmp}/suricata/suricata.log"
    wait(lambda: os.path.exists(log) and "Engine started" in open(log).read(), "Suricata", 180)
    subprocess.run(["ip", "netns", "exec", "fw", "nft", "-f", "-"], check=True, text=True,
                   input=f"table inet trial {{ chain f {{ type filter hook forward priority 10; queue flags fanout to 0-{n - 1}; }}; }}")
    measure(f"Inspected by Suricata, {sum(1 for l in open(args.rules) if l.startswith(('alert', 'drop')))} signatures")


def ready():
    try:
        api("GET", "/status")
        return True
    except Exception:
        return False


try:
    fast = has_flowtable()
    setup()
    if os.path.exists(args.pebble):
        start_pebble()
    fwd = start(fast)
    wait(ready, "ngfwd", 60)
    if args.speed:
        test(t_basic)
        speed()
        sys.exit(1 if failed else 0)
    only = [n for n in args.only.split(",") if n]
    for name, t in [(n, f) for n, f in globals().items() if n.startswith("t_")]:  # in the order above
        if only and t is not t_basic and name[2:] not in only:
            continue
        lacks = "flow table" if t in (t_fast, t_pppoe) and not fast else "PPPoE" if t is t_pppoe and not os.path.exists("/dev/ppp") else ""
        missing = [b for b in {t_tailscale: ("tailscaled", "testcontrol"), t_cloudflared: ("cloudflared",), t_decrypt: ("ngfw-decrypt",)}.get(t, ()) if not os.path.exists(f"{bins}/{b}")]
        if t is t_published and not os.path.exists(args.pebble):
            missing = [args.pebble]
        why = "there is no " + " and no ".join(missing) if missing else lacks and f"this kernel has no {lacks}"
        if why:
            skip(t.__doc__, why)
        else:
            test(t)
finally:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    time.sleep(0.5)
    if failed:
        for n in ("ngfwd", "pebble", "haproxy", "charon-fw", "charon-road", "tailscaled-fw", "tailscaled-road", "testcontrol", "cloudflared", "pppd", "pppoe-server", "dnsmasq", "suricata-block", "suricata-detect", "decrypt", "iperf-client", "iperf-server"):
            if os.path.exists(f"{tmp}/{n}.log"):
                print(f"---- {n}\n" + "".join(open(f"{tmp}/{n}.log", errors="replace").readlines()[-25:]))
    for n in NS:
        subprocess.run(["ip", "netns", "del", n], capture_output=True)
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.rmtree("/etc/netns/wan", ignore_errors=True)
print(f"{len(passed)} passed, {len(failed)} failed, {len(skipped)} skipped")
sys.exit(1 if failed else 0)
