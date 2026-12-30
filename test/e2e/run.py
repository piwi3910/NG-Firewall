#!/usr/bin/env python3
"""End-to-end test of the firewall in network namespaces.

Needs root, nft, ip, dnsmasq, dhclient, dig, conntrack, nc, haproxy and openssl. It builds an
internet, an inside network and a guest VLAN around a namespace that runs
ngfwd, then checks real traffic. Tests of the fast path and of PPPoE are
skipped on kernels without them, unless --require-all is given.
"""
import argparse, http.client, json, os, shutil, signal, socket, subprocess, sys, tempfile, threading, time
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
    run = "run"

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect(f"{tmp}/{self.run}/api.sock")


def api(method, path, body=None, want=(200, 204), run="run"):
    c = Unix("ngfw")
    c.run = run
    c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
    r = c.getresponse()
    data = r.read()
    out = json.loads(data) if data else None
    if r.status not in want:
        raise RuntimeError(f"{method} {path}: {r.status} {out}")
    return out


def edit(change, run="run"):
    d = api("GET", "/config/draft", run=run)
    change(d["config"])
    return api("PUT", "/config/draft", {"revision": d["revision"], "config": d["config"]}, run=run)


def commit(change, run="run", **kw):
    d = edit(change, run)
    assert not d["problems"], d["problems"]
    return api("POST", "/config/commit", {"revision": d["revision"], **kw}, run=run)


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
        if cond():
            return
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
NS = ["fw", "wan", "lan", "guest", "branch", "office", "m1", "m2", "switch", "net", "pc1", "pc2"]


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


def start_branch():
    p = spawn([args.ngfwd, "-state", f"{tmp}/state2", "-run", f"{tmp}/run2", "-root", f"{tmp}/root2", "-listen", ":443",
               "-services=false", "-fast-path=false", "-ports", "bwan,blan"], "branch", "ngfwd-branch")
    wait(lambda: ready("run2"), "the branch", 60)
    return p


def start(fast):
    return spawn([args.ngfwd, "-state", f"{tmp}/state", "-run", f"{tmp}/run", "-root", f"{tmp}/root", "-listen", ":443",
                  "-services=false", f"-fast-path={'true' if fast else 'false'}", "-ports", "wan0,lan0"], "fw", "ngfwd")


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


def t_central():
    "a server manages another firewall, which keeps working without it"
    global fwd
    sh("ip link add bwan netns branch type veth peer name tobranch netns wan")
    sh("ip link add blan netns branch type veth peer name eth0 netns office")
    for ns, dev, addr in [("wan", "tobranch", "192.0.2.1/24"), ("branch", "bwan", "192.0.2.2/24"), ("branch", "blan", "192.168.50.1/24"), ("office", "eth0", "192.168.50.10/24")]:
        sh(f"ip addr add {addr} dev {dev}", ns)
        sh(f"ip link set {dev} up", ns)
    sh("ip route add default via 192.0.2.1", "branch")
    sh("ip route add default via 192.168.50.1", "office")
    for ns in ("wan", "branch"):
        sh("sysctl -qw net.ipv4.ip_forward=1", ns)
    branch = start_branch()
    try:
        assert reaches("office", "198.51.100.7") and reaches("office", "198.51.100.7", 8080), "the branch does not work by itself"

        def serve(c):
            c["central"] = {"role": "server", "addresses": ["203.0.113.2"], "shared": [{"name": "all", "all": True, "config": {
                "policies": [{"name": "no-web", "from": "inside", "to": "outside", "services": ["http"], "action": "reject"}]}}]}
        commit(serve)
        code = api("POST", "/central/invitations", {"name": "branch"})["code"]
        api("POST", "/central/join", {"code": code}, want=(422,), run="run2")  # the zone does not let it in yet
        commit(lambda c: c["zones"][0].update(access=(c["zones"][0].get("access") or []) + ["central"]))
        wait(lambda: reaches("branch", "203.0.113.2", 8444), "the server")
        assert not reaches("branch", "203.0.113.2", 443), "central access opened the web interface too"
        api("POST", "/central/join", {"code": code}, run="run2")

        def branch_state():  # a server that just started has no list yet
            return (api("GET", "/status/central")["firewalls"] or [{"connected": False, "inSync": False}])[0]
        wait(lambda: branch_state()["inSync"], "the shared policy", 30)
        assert not reaches("office", "198.51.100.7") and reaches("office", "198.51.100.7", 8080), "the shared policy is not in force"
        assert reaches("lan", "198.51.100.7"), "it is in force on the server too"
        there = api("GET", "/central/firewalls/branch/api/config/running")
        assert there["central"]["name"] == "branch" and there["policies"][0]["name"] == "no-web", there["policies"]

        # Nothing depends on the server.
        fwd.kill()
        fwd.wait()
        branch.kill()
        branch.wait()
        sh("nft flush ruleset", "branch")
        branch = start_branch()
        assert not reaches("office", "198.51.100.7") and reaches("office", "198.51.100.7", 8080), "the branch needs the server"
        d = api("GET", "/config/draft", run="run2")
        d["config"]["policies"].pop(0)
        api("PUT", "/config/draft", {"revision": d["revision"], "config": d["config"]}, want=(409,), run="run2")
        fwd = start(fast)
        wait(ready, "ngfwd", 60)
        wait(lambda: branch_state()["connected"], "the branch to come back", 60)
        commit(lambda c: c["central"]["shared"][0]["config"]["policies"][0].update(services=["ping"]))
        wait(lambda: reaches("office", "198.51.100.7") and not pings("office", "198.51.100.7"), "the new policy", 30)
    finally:
        branch.terminate()

        def undo(c):
            c.pop("central", None)
            c["zones"][0]["access"] = [a for a in c["zones"][0].get("access") or [] if a != "central"]
        commit(undo)


class Talk:
    """A connection that says something now and then."""
    def __init__(self, ns, addr, port):
        self.p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-uc",
            f"import socket,sys\nc=socket.create_connection(('{addr}',{port}));c.settimeout(20)\nfor l in sys.stdin:\n c.sendall(b'x')\n try: print(c.recv(1).decode())\n except Exception as e: print('dead',e)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        procs.append(self.p)
        self.check()

    def check(self):
        """Says something and returns how long the answer took."""
        t = time.time()
        self.p.stdin.write("\n"); self.p.stdin.flush()
        r = self.p.stdout.readline().strip()
        assert r == "x", "the connection broke: " + r
        return time.time() - t


def start_member(m):
    os.environ["NGFW_CLUSTER_SETTLE"] = "5s"
    dirs = ["-state", f"{tmp}/state-{m}", "-run", f"{tmp}/run-{m}", "-root", f"{tmp}/root-{m}"]
    d = spawn([args.ngfwd, *dirs, "-listen", ":443", "-services=false", f"-fast-path={'true' if fast else 'false'}", "-ports", "x0,x1,x2,c0"], m, "ngfwd-" + m)
    wait(lambda: ready("run-" + m), m, 60)
    return d, spawn([args.ngfwd, "-cluster", *dirs], m, "failover-" + m)


def t_cluster():
    "two firewalls share the work, and connections go on when one fails"
    # The switch joins the same ports of both members with what is behind them.
    for port, peer, addrs, gw in [("x0", "net", ["192.0.2.1/24", "198.51.100.7/32"], None), ("x1", "pc1", ["192.168.60.10/24"], "192.168.60.1"),
                                  ("x2", "pc2", ["192.168.61.10/24"], "192.168.61.1"), ("c0", None, [], None)]:
        sh(f"ip link add br-{port} type bridge", "switch")
        sh(f"ip link set br-{port} up", "switch")
        for ns in ["m1", "m2"] + ([peer] if peer else []):
            dev = "eth0" if ns == peer else port
            sh(f"ip link add {ns}-{port} netns switch type veth peer name {dev} netns {ns}")
            sh(f"ip link set {ns}-{port} master br-{port} up", "switch")
            sh(f"ip link set {dev} up", ns)
        for a in addrs:
            sh(f"ip addr add {a} dev eth0", peer)
        if gw:
            sh(f"ip route add default via {gw}", peer)
    for m in ("m1", "m2"):
        sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1", m)
        # Packets from the other member come through the cable, as in packaging/files/sysctl.conf.
        sh("sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done'", m)
    for port in (80, 8080):
        listen("net", port, f"listen-net-{port}")
    listen("pc1", 80, "listen-pc1")
    spawn([sys.executable, "-c", "import socketserver\nclass H(socketserver.BaseRequestHandler):\n def handle(self):\n  while d:=self.request.recv(9): self.request.sendall(d)\n"
           "class S(socketserver.ThreadingTCPServer):\n allow_reuse_address=True; daemon_threads=True\nS(('0.0.0.0',7000),H).serve_forever()"], "net", "echo")
    ps = [*start_member("m1"), *start_member("m2")]
    status = lambda m: api("GET", "/status/cluster", run="run-" + m)
    work = lambda m: next(x["active"] for x in status(m)["members"] if x["name"] == m)
    has = lambda m, a: f" {a}/" in sh("ip -4 addr show", m).stdout
    def both(a, b):  # what each member serves
        return lambda: work("m1") == a and work("m2") == b and [has(m, "192.168.61.1") for m in ("m1", "m2")] == ["x2" in a, "x2" in b]
    synced = lambda: all(len(status(m)["members"]) == 2 and all(x["online"] and x["inSync"] for x in status(m)["members"]) for m in ("m1", "m2"))
    def power(m, on):
        for port in ("x0", "x1", "x2", "c0"):
            sh(f"ip link set {m}-{port} {'up' if on else 'down'}", "switch")
    everything = ["x0", "x1", "x2"]
    try:
        def base(c):
            c["interfaces"] = [{"name": "x0", "type": "ethernet", "mode": "static", "addresses": ["192.0.2.2/24"]},
                               {"name": "x1", "type": "ethernet", "mode": "static", "addresses": ["192.168.60.1/24"]},
                               {"name": "x2", "type": "ethernet", "mode": "static", "addresses": ["192.168.61.1/24"]},
                               {"name": "c0", "type": "ethernet", "mode": "none"}]
            c["zones"] = [{"name": "outside", "interfaces": ["x0"]}, {"name": "inside", "interfaces": ["x1"], "access": ["https", "ping"]}, {"name": "second", "interfaces": ["x2"]}]
            c["routes"] = [{"destination": "0.0.0.0/0", "gateway": "192.0.2.1"}]
            c["dhcp"] = []
            c["sourceNat"] = [{"name": "internet", "to": "outside"}]
            c["services"] = (c.get("services") or []) + [{"name": "echo", "protocol": "tcp", "ports": ["7000"]}]
            c["policies"] = [{"name": "one-out", "from": "inside", "to": "outside", "action": "allow"},
                             {"name": "two-out", "from": "second", "to": "outside", "services": ["http", "echo"], "action": "allow"},
                             {"name": "two-one", "from": "second", "to": "inside", "services": ["http"], "action": "allow"}]
        commit(base, "run-m1")
        api("POST", "/cluster", {"name": "m1", "link": "c0"}, run="run-m1")
        wait(lambda: seen_as("pc1", "198.51.100.7", 80) == "192.0.2.2", "the first member", 15)
        code = api("POST", "/cluster/invitations", {"name": "m2"}, run="run-m1")["code"]
        api("POST", "/cluster/join", {"code": code}, run="run-m2")
        api("POST", "/cluster/join", {"code": code}, want=(422,), run="run-m2")
        wait(synced, "both members", 30)
        wait(both(everything, []), "the first member to keep the work")
        assert "serves x0" not in open(f"{tmp}/ngfwd-m2.log").read(), "both worked for a moment"
        assert reaches("pc1", "192.168.60.1", 443), "the firewall cannot be managed"
        assert not reaches("pc1", "192.168.60.1", 8445), "the port for members is open to all"

        # A policy forbids new connections, so only a known one goes on.
        talk = Talk("pc1", "198.51.100.7", 7000)
        commit(lambda c: c["policies"].insert(0, {"name": "no-echo", "from": "inside", "to": "outside", "services": ["echo"], "action": "deny"}), "run-m2")
        wait(lambda: api("GET", "/config/running", run="run-m1")["policies"][0]["name"] == "no-echo", "the change to reach the other member")
        assert not reaches("pc1", "198.51.100.7", 7000)
        talk.check()
        time.sleep(1)

        sh("ip link set m1-c0 down", "switch")
        time.sleep(2.5)
        assert both(everything, [])(), "a broken cable makes both work"
        assert "cable" in status("m1").get("problem", ""), status("m1")
        sh("ip link set m1-c0 up", "switch")
        wait(synced, "the cable", 30)
        time.sleep(2)

        power("m1", False)
        gap = talk.check()
        print(f"     an idle connection answered {gap:.1f} s after the power failed", flush=True)
        assert gap < 7 and work("m2") == everything, gap
        assert seen_as("pc1", "198.51.100.7", 80) == "192.0.2.2" and not reaches("pc1", "198.51.100.7", 7000)
        commit(lambda c: c["system"].update(hostname="changed-apart"), "run-m2")
        power("m1", True)
        wait(synced, "the first member to come back", 30)
        wait(both([], everything), "the first member to stay in reserve")
        time.sleep(6)
        assert both([], everything)() and api("GET", "/config/running", run="run-m1")["system"]["hostname"] == "changed-apart"
        talk.check()

        # Each member has a network now. The first one has the internet.
        commit(lambda c: c["cluster"]["members"][1].update(interfaces=["x2"]), "run-m1")
        wait(both(["x0", "x1"], ["x2"]), "both to work", 20)
        talk.check()
        assert seen_as("pc2", "198.51.100.7", 80) == "192.0.2.2", "no way across the cable"
        assert not reaches("pc2", "198.51.100.7", 8080) and seen_as("pc2", "192.168.60.10", 80) == "192.168.61.10"
        assert not reaches("pc1", "192.168.61.10", 80) and not pings("pc1", "192.168.61.10")
        across = Talk("pc2", "198.51.100.7", 7000)
        commit(lambda c: c["policies"][2].update(services=["http"]), "run-m1")
        wait(lambda: not reaches("pc2", "198.51.100.7", 7000), "the policy")
        time.sleep(1)
        power("m2", False)
        gap = across.check()
        print(f"     a connection across the cable answered after {gap:.1f} s", flush=True)
        assert gap < 7 and work("m1") == everything, gap
        # Where work moves between members that both go on, policies decide again.
        commit(lambda c: c["policies"][2].update(services=["http", "echo"]), "run-m1")
        power("m2", True)
        wait(both(["x0", "x1"], ["x2"]), "the second member to take its work back", 30)
        across.check()
        api("PUT", "/cluster/members/m1/standby", {"standby": True}, run="run-m2")
        wait(both([], everything), "the first member to hand over")
        assert talk.check() < 1.5 and across.check() < 1.5
        api("PUT", "/cluster/members/m1/standby", {"standby": False}, run="run-m2")
        wait(both(["x0", "x1"], ["x2"]), "the first member to work again", 20)
        assert talk.check() < 1.5 and across.check() < 1.5

        api("DELETE", "/cluster/members/m2", run="run-m1")
        wait(lambda: work("m1") == everything and status("m2").get("removed") and not has("m2", "192.168.61.1"), "the second member to go", 20)
        assert reaches("pc2", "198.51.100.7") and talk.check() < 1.5
        api("POST", "/cluster/leave", run="run-m1")
        assert status("m1")["members"] == []
    finally:
        for p in reversed(ps):
            p.terminate()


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


def ready(run="run"):
    try:
        api("GET", "/status", run=run)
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
        why = "there is no " + args.pebble if t is t_published and not os.path.exists(args.pebble) else lacks and f"this kernel has no {lacks}"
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
        for n in ("ngfwd", "ngfwd-branch", "ngfwd-m1", "failover-m1", "ngfwd-m2", "failover-m2", "pebble", "haproxy", "pppd", "pppoe-server", "dnsmasq", "iperf-client", "iperf-server"):
            if os.path.exists(f"{tmp}/{n}.log"):
                print(f"---- {n}\n" + "".join(open(f"{tmp}/{n}.log", errors="replace").readlines()[-25:]))
    for n in NS:
        subprocess.run(["ip", "netns", "del", n], capture_output=True)
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.rmtree("/etc/netns/wan", ignore_errors=True)
print(f"{len(passed)} passed, {len(failed)} failed, {len(skipped)} skipped")
sys.exit(1 if failed else 0)
