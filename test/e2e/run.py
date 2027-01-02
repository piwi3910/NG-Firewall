#!/usr/bin/env python3
"""End-to-end test of the firewall in network namespaces.

Needs root, nft, ip, dnsmasq, dhclient, dig, conntrack, nc, ssh, sshd,
freeradius, eapol_test and sshpass. It builds an
Needs root, nft, ip, dnsmasq, dhclient, dig, conntrack, nc, haproxy and openssl. It builds an
internet, an inside network and a guest VLAN around a namespace that runs
kvguardd, then checks real traffic. Tests of the fast path and of PPPoE are
skipped on kernels without them, unless --require-all is given.
"""
import argparse, base64, contextlib, hashlib, hmac, html, http.client, ipaddress, json, os, re, shlex, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time, types, urllib.parse
import http.server

ap = argparse.ArgumentParser()
ap.add_argument("--kvguardd", required=True)
ap.add_argument("--require-all", action="store_true")
ap.add_argument("--only", default="", help="names of tests to run, such as objects,feed. The first always runs")
ap.add_argument("--part", help="run only a part of the tests, such as 2/4, so that machines can share them")
ap.add_argument("--speed", action="store_true", help="measure speed instead of testing. Everything shares this machine, so only the differences mean something")
ap.add_argument("--rules", default="/var/lib/suricata/rules/suricata.rules", help="signatures for the inspected path, with --speed")
ap.add_argument("--pebble", default="build/pebble", help="a test certificate authority, which make e2e builds")
args = ap.parse_args()
tmp = tempfile.mkdtemp(prefix="kvguard-e2e-")
os.chmod(tmp, 0o755)
procs, passed, failed, skipped = [], [], [], []
bins = os.path.dirname(os.path.abspath(args.kvguardd))


def sh(cmd, ns=None, check=True, timeout=30):
    if ns:
        cmd = f"ip netns exec {ns} " + cmd
    # On GitHub, input of its own has a byte now and then. nc sends it, and a server that
    # does not read it resets the connection, so its answer gets lost.
    r = subprocess.run(cmd, shell=True, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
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
    c = Unix("kvguard")
    c.run = run
    c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
    r = c.getresponse()
    data = r.read()
    out = json.loads(data) if data else None
    if r.status not in want:
        raise RuntimeError(f"{method} {path}: {r.status} {out}")
    return out


def api_text(path):
    c = Unix("kvguard")
    c.request("GET", "/api/v1" + path)
    return c.getresponse().read().decode()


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
        if got := cond():
            return got
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for " + what)


def listen(ns, port, name):
    # Answers with the address the connection came from. It reads what the client says after
    # that, because closing with something unread sends a reset, which can overtake the answer.
    code = (
        "import socketserver\n"
        "class H(socketserver.BaseRequestHandler):\n"
        " def handle(self):\n"
        "  self.request.sendall(self.client_address[0].encode()); self.request.shutdown(1); self.request.settimeout(2)\n"
        "  try:\n"
        "   while self.request.recv(65536): pass\n"
        "  except OSError: pass\n"
        "class S(socketserver.ThreadingTCPServer):\n"
        " address_family=10; allow_reuse_address=True; daemon_threads=True\n"
        f"S(('::',{port}),H).serve_forever()\n"
    )
    p = spawn([sys.executable, "-c", code], ns, name)
    wait(lambda: sh(f"ss -Hltn sport = :{port}", ns).stdout, f"{name} to listen")
    return p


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
NS = ["fw", "wan", "lan", "guest", "road", "branch", "office", "m1", "m2", "switch", "net", "pc1", "pc2", "hub", "far", "far-in"]


def setup():
    for n in NS:
        sh(f"ip netns del {n}", check=False)
        sh(f"ip netns add {n}")
        sh("ip link set lo up", n)
        sh("sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0", n)
    sh("ip link add wan0 netns fw type veth peer name eth0 netns wan")
    sh("ip link add lan0 netns fw type veth peer name trunk netns lan")
    # A VLAN-aware view of the trunk: untagged is inside, VLAN 20 is guest.
    # The guest is a device of its own, so it has its own hardware address.
    sh("ip link add link trunk name v20 address 02:00:00:00:20:10 type vlan id 20", "lan")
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
    sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.netfilter.nf_conntrack_acct=1", "fw")
    for ns, port in [("wan", 80), ("wan", 8080), ("lan", 80), ("lan", 8443), ("guest", 80)]:
        listen(ns, port, f"listen-{ns}-{port}")


def start_branch():
    p = spawn([args.kvguardd, "-state", f"{tmp}/state2", "-run", f"{tmp}/run2", "-root", f"{tmp}/root2",
               "-services=false", "-fast-path=false", "-ports", "bwan,blan"], "branch", "kvguardd-branch")
    wait(lambda: ready("run2"), "the branch", 60)
    return p


def start(fast):
    return spawn([args.kvguardd, "-state", f"{tmp}/state", "-run", f"{tmp}/run", "-log", f"{tmp}/log", "-root", f"{tmp}/root",
                  "-services=false", "-tunnels", f"-fast-path={'true' if fast else 'false'}", "-websites", "http://127.0.0.1:8096/%s.txt", "-ports", "wan0,lan0"], "fw", "kvguardd")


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


plain = {}  # the configuration before any other test changed it


def t_basic():
    "inside reaches the outside, the outside does not reach in"
    commit(configure)
    plain.update(api("GET", "/config/running"))
    # The first commit brings the links up, which takes a moment.
    wait(lambda: pings("lan", "203.0.113.1"), "the first connection", 10)
    seen = seen_as("lan", "203.0.113.1", 80)
    assert seen == "203.0.113.2", f"no source NAT, the sender is {seen!r}"
    assert reaches("lan", "2001:db8:1::1"), "IPv6 out"
    assert not reaches("wan", "192.168.1.10") and not reaches("wan", "2001:db8:2::10")


def t_guest():
    "guest reaches the web outside, not the inside, and nothing else"
    assert reaches("guest", "203.0.113.1", 80)
    assert not reaches("guest", "203.0.113.1", 8080)
    assert not reaches("guest", "192.168.1.10") and not pings("guest", "192.168.1.10")
    m = {p["name"]: p["matches"] for p in api("GET", "/status/policies")}
    assert m["guest-web"] >= 1, m


def echo():
    # Answers every byte, so a test sees when a connection stops.
    code = ("import socketserver\n"
            "class H(socketserver.BaseRequestHandler):\n"
            " def handle(self):\n"
            "  while b := self.request.recv(100): self.request.sendall(b)\n"
            "class S(socketserver.ThreadingTCPServer): allow_reuse_address=True; daemon_threads=True\n"
            "S(('',5001),H).serve_forever()\n")
    if not sh("ss -Hltn sport = :5001", "wan").stdout:
        spawn([sys.executable, "-c", code], "wan", "guest-echo")
        wait(lambda: sh("ss -Hltn sport = :5001", "wan").stdout, "the echo")


def t_guest_login():
    "guests get no further than a page until they accept, use a voucher or sign in"
    before = api("GET", "/config/running")
    mac = sh("cat /sys/class/net/v20/address", "guest").stdout.strip()
    page = "http://192.168.20.1:28006"
    translator = []
    def curl(url, *form, more=""):
        data = " ".join("--data-urlencode " + shlex.quote(f) for f in form)
        return sh(f"curl -sS -m 5 {more} {data} {url}", "guest", check=False).stdout
    echo()
    def talk():
        "a connection that says when it is open, and ends when nothing answers"
        p = subprocess.Popen(["ip", "netns", "exec", "guest", sys.executable, "-c",
            "import socket,time\ns=socket.create_connection(('203.0.113.1',5001),5)\ns.settimeout(4)\nfor n in range(10**6):\n s.sendall(b'x'); assert s.recv(1); n==20 and print('open',flush=True); time.sleep(.02)"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        assert p.stdout.readline() == "open\n"
        return p
    def captive():
        return json.loads(curl(page + "/api"))["captive"]
    def f(c):
        c["policies"].append({"name": "guest-more", "from": "guest", "to": "outside", "action": "allow"})
        c["addresses"].append({"name": "shop", "type": "static", "values": ["198.51.100.8"]})
        c["guestAccess"] = {"enabled": True, "zones": ["guest"], "methods": ["terms", "voucher"], "terms": ["Be kind."], "allow": ["shop"], "hours": 1}
    # A connection from before must not go on.
    commit(lambda c: c["policies"].append({"name": "guest-more", "from": "guest", "to": "outside", "action": "allow"}))
    old = talk()
    commit(lambda c: (c["policies"].pop(), f(c)))
    wait(lambda: captive() is True, "the page")
    assert old.wait(15) != 0
    try:
        assert not reaches("guest", "203.0.113.1", 8080) and not pings("guest", "203.0.113.1") and not reaches("guest", "192.168.1.10", 8443)
        assert reaches("guest", "198.51.100.8", 80), "an address that needs no sign-in"
        assert reaches("lan", "203.0.113.1", 80), "the inside is no guest"
        head = curl("http://203.0.113.1/generate_204", more="-i")
        assert " 302 " in head and "Location: " + page + "/" in head and "Connection: close" in head, head
        assert "Be kind." in curl(page + "/")
        why = api("POST", "/tools/policy-test", {"source": "192.168.20.10", "destination": "203.0.113.1", "protocol": "tcp", "port": 8080})
        assert why["action"] == "deny" and "sign in" in why["reason"], why

        curl(page + "/", "method=terms")
        assert captive() is False and reaches("guest", "203.0.113.1", 8080) and reaches("guest", "203.0.113.1", 80)
        assert not reaches("guest", "192.168.1.10", 80), "policies still decide"
        d, = api("GET", "/status/guests")["devices"]
        assert d["mac"] == mac and d["method"] == "terms" and "192.168.20.10" in d["addresses"], d

        # New rules keep who signed in. Signing out ends open connections, also on the fast path.
        commit(lambda c: c["policies"].append({"name": "another", "from": "guest", "to": "outside", "action": "allow"}))
        assert reaches("guest", "203.0.113.1", 8080)
        now = talk()
        api("DELETE", f"/status/guests/devices/{mac}")
        assert now.wait(15) != 0
        assert captive() is True and not reaches("guest", "203.0.113.1", 8080)

        v, = api("POST", "/status/guests/vouchers", {"hours": 2, "description": "Room 1"})
        assert "not correct" in curl(page + "/", "method=voucher", "voucher=AAAAA-AAAAA")
        curl(page + "/", "method=voucher", "voucher=" + v["code"].lower().replace("-", " "))
        assert captive() is False and reaches("guest", "203.0.113.1", 8080)
        assert api("GET", "/status/guests/vouchers")[0]["used"] == 1
        api("DELETE", "/status/guests/vouchers/" + v["code"])
        wait(lambda: captive() is True and not reaches("guest", "203.0.113.1", 8080), "the end of the voucher")

        # The kernel lets nobody through after the time is over.
        curl(page + "/", "method=terms")
        def over():
            # The firewall writes its own list again now and then after a commit.
            sh(f"nft 'delete element inet kvguard guests {{ {mac} }}; add element inet kvguard guests {{ {mac} timeout 1s }}'", "fw", check=False)
            time.sleep(1.5)
            return not reaches("guest", "203.0.113.1", 8080)
        wait(over, "the end of the time in the kernel")

        # The same with IPv6, and for IPv4 servers behind the translation.
        api("DELETE", f"/status/guests/devices/{mac}")
        four = lambda a: "2001:db8:64::" + ipaddress.ip_address(a).packed.hex(":", 2)
        for ns, x in (("fw", "ip addr add 2001:db8:20::1/64 dev guest20 nodad"), ("guest", "ip addr add 2001:db8:20::10/64 dev v20 nodad"),
                      ("guest", "ip -6 route replace default via 2001:db8:20::1"), ("wan", "ip -6 route add 2001:db8:20::/64 via 2001:db8:1::2")):
            sh(x, ns)
        def six(c):
            next(i for i in c["interfaces"] if i["name"] == "guest20")["addresses"].append("2001:db8:20::1/64")
            c["nat64"] = {"enabled": True, "zone": "outside", "prefix": "2001:db8:64::/96", "ipv6OnlyNetworks": ["guest20"]}
        commit(six)
        open(f"{tmp}/tayga.conf", "w").write(generated("tayga.conf"))
        sh(f"tayga --mktun --config {tmp}/tayga.conf", "fw")
        sh("ip link set nat64 up", "fw")
        for r in ("2001:db8:64::/96", "198.18.0.0/16", "fd6e:6766:6464::1/128"):
            sh(f"ip route add {r} dev nat64", "fw")
        translator.append(spawn(["tayga", "--nodetach", "-d", "--config", f"{tmp}/tayga.conf"], "fw", "tayga"))
        wait(lambda: reaches("guest", four("198.51.100.8"), 80), "an address that needs no sign-in, translated")
        for a in ("2001:db8:1::1", four("203.0.113.1"), "2001:db8:2::10"):
            assert not reaches("guest", a, 8080) and not pings("guest", a), f"a guest who did not sign in reaches {a}"
        here = "http://[2001:db8:20::1]:28006/"
        head = curl("'http://[2001:db8:1::1]/generate_204'", more="-g -i")
        assert " 302 " in head and "Location: " + here in head, head
        curl(f"'{here}'", "method=terms", more="-g")
        assert reaches("guest", "2001:db8:1::1", 8080) and reaches("guest", four("203.0.113.1"), 8080), "a guest who signed in"
        api("DELETE", f"/status/guests/devices/{mac}")
        wait(lambda: not reaches("guest", "2001:db8:1::1", 8080) and not reaches("guest", four("203.0.113.1"), 8080), "the end with IPv6")
    finally:
        for p in translator:
            p.terminate(); p.wait()
        sh("ip link del nat64", "fw", check=False)
        def undo(c):
            for k in ("policies", "addresses"):
                c[k] = before[k]
            c.pop("guestAccess", None); c.pop("nat64", None)
            next(i for i in c["interfaces"] if i["name"] == "guest20")["addresses"] = ["192.168.20.1/24"]
        commit(undo)
        for ns, x in (("fw", "ip addr del 2001:db8:20::1/64 dev guest20"), ("guest", "ip addr del 2001:db8:20::10/64 dev v20"), ("wan", "ip -6 route del 2001:db8:20::/64")):
            sh(x, ns, check=False)
    assert reaches("guest", "203.0.113.1", 80), "all is as before"
    wait(lambda: not sh("ss -Hltn sport = :28006", "fw").stdout, "the page to stop")


def t_manage():
    "only zones with access reach the firewall itself"
    assert reaches("lan", "192.168.1.1", 4443)
    assert not reaches("guest", "192.168.20.1", 4443) and not reaches("guest", "192.168.1.1", 4443)
    assert not reaches("wan", "203.0.113.2", 4443) and not pings("wan", "203.0.113.2")

    # Port 443 leads there, for everybody who may use it, and for the update check of earlier versions.
    get = lambda ns, url: sh(f"curl -gsk -m 5 -o /dev/null -w '%{{http_code}} %{{redirect_url}}' '{url}'", ns, check=False).stdout
    for host in ("192.168.1.1", "[2001:db8:2::1]"):
        assert get("lan", f"https://{host}/system?a=1") == f"308 https://{host}:4443/system?a=1", get("lan", f"https://{host}/system?a=1")
    # Programs from before the API had this port: monitoring, scripts and the Kubernetes operator.
    key = api("POST", "/users/admin/tokens", {"name": "from-before"})["token"]
    for port in ("", ":4443"):
        r = sh(f"curl -sk -m 5 -H 'Authorization: Bearer {key}' https://192.168.1.1{port}/api/v1/metrics", "lan", check=False).stdout
        assert "kvguard_" in r or "ngfw_" in r, r[:300]
    api("DELETE", "/users/admin/tokens/from-before")
    assert get("fw", "https://127.0.0.1/") == "308 https://127.0.0.1:4443/", get("fw", "https://127.0.0.1/")
    assert not reaches("guest", "192.168.20.1", 443) and not reaches("wan", "203.0.113.2", 443)

    # It moves with a commit, and back again.
    commit(lambda c: c["system"].update(webPort=8444))
    wait(lambda: get("lan", "https://192.168.1.1/") == "308 https://192.168.1.1:8444/" and reaches("lan", "192.168.1.1", 8444), "the other port", 20)
    assert not reaches("lan", "192.168.1.1", 4443) and not reaches("guest", "192.168.20.1", 8444)
    commit(lambda c: c["system"].pop("webPort"))
    wait(lambda: reaches("lan", "192.168.1.1", 4443), "the usual port", 20)


def t_only_api():
    "a zone with access api reaches the API with a key on the port of the web interface, and nothing else there"
    before = api("GET", "/config/running")

    def access(c):
        for z in c["zones"]:
            if z["name"] == "guest":
                z["access"] = ["dns", "api"]
    commit(access)
    key = api("POST", "/users/admin/tokens", {"name": "only-api"})["token"]

    def get(ns, host, path, *more):
        return sh(f"curl -gsk -m 5 -o /dev/null -w '%{{http_code}}' {' '.join(more)} 'https://{host}:4443{path}'", ns, check=False).stdout.strip()
    bearer = [f"-H 'Authorization: Bearer {key}'"]
    try:
        wait(lambda: get("guest", "192.168.20.1", "/api/v1/status", *bearer) == "200", "the API")
        assert get("guest", "192.168.20.1", "/") == "401", "the web interface is open to the guests"
        assert sh(f"curl -sk -m 5 -o /dev/null -w '%{{http_code}}' {bearer[0]} https://192.168.20.1/api/v1/status", "guest", check=False).stdout == "200", "port 443 from before"
        assert sh(f"curl -skL -m 5 -o /dev/null -w '%{{http_code}}' https://192.168.20.1/", "guest", check=False).stdout == "401", "port 443 leads to the web interface"
        assert get("guest", "192.168.1.1", "/") == "401", "another address of the firewall shows the web interface"
        assert get("lan", "192.168.1.1", "/api/v1/status", *bearer) == "200"
        assert get("lan", "192.168.1.1", "/oauth/authorize") != "403" and get("guest", "192.168.20.1", "/oauth/authorize") == "403"
        assert get("lan", "[2001:db8:2::1]", "/oauth/authorize") != "403", "IPv6 inside"
        assert not reaches("wan", "203.0.113.2", 4443)
    finally:
        api("DELETE", "/users/admin/tokens/only-api")
        commit(lambda c: (c.clear(), c.update(before)))


def t_dhcp_dns():
    "devices get an address and names from the firewall"
    conf = open(f"{tmp}/root/etc/kvguard/generated/dnsmasq.conf").read().replace("/var/lib/kvguard/", f"{tmp}/").replace("=/etc/kvguard/", f"={tmp}/root/etc/kvguard/")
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
    "a policy sends a port to a server inside, and only lets the traffic in when it says allow"
    def send(c):
        c["services"] += [{"name": "alt-https", "protocol": "tcp", "ports": ["8443"]}, {"name": "nine", "protocol": "tcp", "ports": ["9000"]}]
        c["policies"] += [{"name": "web", "from": "outside", "action": "continue", "services": ["alt-https"], "sendTo": {"address": "192.168.1.10"}},
                          {"name": "alt", "from": "outside", "action": "allow", "services": ["nine"], "sendTo": {"address": "192.168.1.10", "port": "80"}}]
    commit(send)
    assert not reaches("wan", "203.0.113.2", 8443), "nothing allows this"
    commit(lambda c: c["policies"][-2].update(action="allow"))
    assert seen_as("wan", "203.0.113.2", 8443) == "203.0.113.1"
    assert reaches("wan", "203.0.113.2", 9000)


def t_app_addresses():
    "an app is at the address of the firewall, or at one of its own in a network, for the zones that may open it"
    before = api("GET", "/config/running")
    def install(name, **how):
        a = api("POST", "/container-apps/ntfy/install", {"name": name, **how})
        assert not a["draft"]["problems"], a["draft"]["problems"]
        return a
    a = install("here", firewallAddress=True, **{"from": ["inside"]})
    b = install("there", interface="lan0", address="192.168.1.50")
    c = install("again", firewallAddress=True, **{"from": ["inside"]})
    assert [x.get("web") for x in (a, b, c)] == ["http://192.168.1.1", "http://192.168.1.50", "http://192.168.1.1:8080"], [x.get("web") for x in (a, b, c)]
    config = c["draft"]["config"]
    # Nothing starts containers here, so an address and a listener stand for each.
    planned = {x["name"]: x["address"] for x in config["allocations"]}
    bridge = next(x for x in config["subnets"] if x["name"] == "apps")["prefix"].replace(".0/", ".1/")
    sh("ip netns del app", check=False)
    sh("ip netns add app")
    listener = None
    try:
        for x in ("ip link add apps type bridge", "ip link set apps up", "ip link add a0 type veth peer name eth0 netns app", "ip link set a0 master apps up"):
            sh(x, "fw")
        sh(f"ip addr add {bridge} dev apps", "fw")
        for x in config["containers"]:
            sh(f"ip addr add {planned[x['address']]}/24 dev eth0", "app")
        sh("ip link set eth0 up", "app")
        sh(f"ip route add default via {bridge.split('/')[0]}", "app")
        sh("ip addr add 192.168.1.50/32 dev lan0", "fw")
        listener = listen("app", 80, "listen-app")
        api("POST", "/config/commit", {"revision": c["draft"]["revision"], "confirmMinutes": 0})
        for address, port in (("192.168.1.1", 80), ("192.168.1.50", 80), ("192.168.1.1", 8080)):
            wait(lambda: seen_as("lan", address, port) == "192.168.1.10", f"the app at {address}:{port}", 5)
            assert not reaches("guest", address, port), "open for a zone that was not chosen"
        assert seen_as("app", "203.0.113.1", 80) == "203.0.113.2", "the app does not reach the internet"
        assert seen_as("fw", "192.168.1.10", 80) == "192.168.1.1", "the address of the app became that of the firewall"
        for n in ("here", "there", "again"):
            d = api("DELETE", f"/installed-apps/{n}")
        api("POST", "/config/commit", {"revision": d["revision"], "confirmMinutes": 0})
        assert not reaches("lan", "192.168.1.1", 8080) and not reaches("lan", "192.168.1.50", 80)
        assert "192.168.1.50/32" not in json.dumps(api("GET", "/config/running"))
    finally:
        sh("ip addr del 192.168.1.50/32 dev lan0; ip netns exec fw ip link del apps", "fw", check=False)
        if listener:
            listener.terminate()
        sh("ip netns del app", check=False)
        # Usually nothing is left to undo: an app takes away what was there for it.
        if api("GET", "/config/running") != before:
            commit(lambda c: (c.clear(), c.update(before)))


def t_machine_at_port():
    "a virtual machine at an ordinary port is a device there with its whole address"
    before = api("GET", "/config/running")
    place = "/etc/kvguard/generated/container-networks.json"
    lease = "/run/systemd/netif/leases/" + sh("cat /sys/class/net/wan0/ifindex", "fw").stdout.strip()
    there = [d for d in ("/etc/kvguard", "/run/systemd/netif") if os.path.exists(d)]
    assert not os.path.exists(place), "this machine is a firewall itself"
    machines, mine = {"one": "192.168.1.63", "two": "192.168.1.64"}, []

    def plugin(command, name):
        # As containerd calls it.
        env = f"env CNI_COMMAND={command} CNI_IFNAME=eth0 CNI_CONTAINERID={name}-id CNI_NETNS=/run/netns/vm-{name} CNI_ARGS='K8S_POD_NAME=virt-launcher-{name}-abcde'"
        r = sh(f"{env} {bins}/ngfw-cni", "fw", check=False)
        assert not r.returncode, r.stdout + r.stderr
        return r.stdout

    try:
        commit(lambda c: c.update(virtualMachines=[{"name": n, "interface": "lan0", "address": a} for n, a in machines.items()]))
        os.makedirs(os.path.dirname(place), exist_ok=True)
        shutil.copy(f"{tmp}/root{place}", place)
        places = json.load(open(place))
        for n in machines:
            sh(f"ip netns del vm-{n}", check=False)
            sh(f"ip netns add vm-{n}")
            sh("ip link set lo up", f"vm-{n}")
            plugin("ADD", n)
            # KubeVirt gives the machine an address of its own behind this cable.
            sh(f"ip link set eth0 address {places[f'virt-launcher-{n}']['mac']}", f"vm-{n}")
            mine.append(listen(f"vm-{n}", 80, f"listen-vm-{n}"))
        assert seen_as("lan", machines["one"], 80) == "192.168.1.10", "a device there does not reach it"
        assert seen_as("vm-one", "192.168.1.10", 80) == machines["one"], "it does not reach a device there"
        assert seen_as("fw", machines["one"], 80) == "192.168.1.1", "the firewall does not reach it"
        assert seen_as("vm-one", machines["two"], 80) == machines["one"], "the machines do not reach each other"
        assert seen_as("vm-one", "203.0.113.1", 80) == "203.0.113.2", "it does not reach the internet"
        assert seen_as("lan", "203.0.113.1", 80) == "203.0.113.2", "the others lost the internet"
        assert reaches("guest", "203.0.113.1") and not reaches("guest", machines["one"]), "the guest network"

        # Each broadcast comes without copies, and none from a VLAN on the same port.
        dump = subprocess.Popen(["ip", "netns", "exec", "vm-two", "tcpdump", "-Z", "root", "-Uleni", "eth0", "-Qin", "arp"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        mine.append(dump)
        time.sleep(1.5)
        for ns, a in (("lan", "192.168.1.201"), ("vm-one", "192.168.1.202"), ("fw", "192.168.1.203"), ("guest", "192.168.20.204")):
            sh(f"ping -c 1 -W 1 {a}", ns, check=False)
        time.sleep(0.5)
        dump.terminate()
        heard = dump.stdout.read()
        # The kernel asks up to three times, a second apart. More are copies.
        assert all(1 <= heard.count(f"who-has 192.168.1.20{n} ") <= 3 for n in (1, 2, 3)) and "192.168.20." not in heard, heard

        # It does not get an address from the server of the network, nor speak for others.
        counts = lambda: "".join(sh(f"tc -s filter show dev {l['ifname']} ingress", "fw").stdout for l in json.loads(sh("ip -j link", "fw").stdout) if l["ifname"].startswith("ctr-"))
        sh("bash -c 'echo hello >/dev/udp/192.168.1.10/67'", "vm-one")
        assert re.search(r"dst_port 67.*?Sent [1-9]", counts(), re.S), counts()
        sh("ip link set eth0 address 02:00:00:00:00:99", "vm-one")
        assert not pings("vm-one", "192.168.1.10"), "it took the hardware address of somebody else"

        # The second one stays when the first leaves, and the first comes back.
        plugin("DEL", "one")
        assert seen_as("lan", machines["two"], 80) == "192.168.1.10"
        plugin("ADD", "one")
        sh(f"ip link set eth0 address {places['virt-launcher-one']['mac']}", "vm-one")
        wait(lambda: seen_as("lan", machines["one"], 80) == "192.168.1.10", "the machine after a restart")

        # Where a router gives the firewall its address, it says what the network is like.
        plugin("DEL", "one")
        places["virt-launcher-one"].update(port="wan0", address="203.0.113.61", gateway="")
        json.dump(places, open(place, "w"))
        os.makedirs(os.path.dirname(lease), exist_ok=True)
        with open(lease, "w") as f:
            f.write("# a lease\nADDRESS=203.0.113.2\nNETMASK=255.255.255.0\nROUTER=203.0.113.1\nDNS=203.0.113.1\n")
        plugin("ADD", "one")
        sh(f"ip link set eth0 address {places['virt-launcher-one']['mac']}", "vm-one")
        wait(lambda: seen_as("wan", "203.0.113.61", 80) == "203.0.113.1", "the machine at the other port")
        assert "default via 203.0.113.1 " in sh("ip route", "vm-one").stdout
        assert seen_as("lan", "203.0.113.1", 80) == "203.0.113.2", "the others lost the internet"
    finally:
        for p in mine:
            p.terminate()
        for n in machines:
            sh(f"ip netns del vm-{n}", check=False)
        for port in ("lan0", "wan0"):
            sh(f"nft delete table netdev kvguard-plugs-{port}", "fw", check=False)
        for f in (place, lease):
            if os.path.exists(f):
                os.remove(f)
        for d in ("/etc/kvguard", "/run/systemd/netif"):
            if d not in there:
                shutil.rmtree(d, ignore_errors=True)
        commit(lambda c: (c.clear(), c.update(before)))


def t_apps_apart():
    "an app reaches other apps and the firewall only when a policy says so, and cannot pose as somebody else"
    before = api("GET", "/config/running")
    place = "/etc/kvguard/generated/container-networks.json"
    there = os.path.exists("/etc/kvguard")
    assert not os.path.exists(place), "this machine is a firewall itself"
    apps = {"web": "172.30.9.11", "db": "172.30.9.12", "other": "172.30.9.13", "near": "172.30.9.14"}
    mine = []

    def plugin(command, pod, ns):
        env = f"env CNI_COMMAND={command} CNI_IFNAME=eth0 CNI_CONTAINERID={ns}-id CNI_NETNS=/run/netns/{ns} CNI_ARGS='K8S_POD_NAME={pod}'"
        r = sh(f"{env} {bins}/ngfw-cni", "fw", check=False)
        assert not r.returncode, r.stdout + r.stderr

    def change(c):
        c["interfaces"].append({"name": "apps9", "type": "bridge", "mode": "static", "addresses": ["172.30.9.1/24"]})
        c["zones"].append({"name": "apps9", "interfaces": ["apps9"], "access": ["dns"]})
        c["policies"].append({"name": "apps-out", "from": "apps9", "to": "outside", "action": "allow"})
        c["containers"] = [{"name": n, "image": "x", "interface": "apps9", "address": a, "description": d} for (n, a), d in
                           zip(list(apps.items())[:3], ("From a Docker Compose file, pod shop/web", "From a Docker Compose file, pod shop/db", "On its own"))]
        c["virtualMachines"] = [{"name": "near", "interface": "apps9", "address": "172.30.9.14"}]

    try:
        for x in ("ip link add apps9 type bridge", "ip link set apps9 up", "ip addr add 172.30.9.1/24 dev apps9",
                  "ip link add plat type dummy", "ip addr add 198.18.0.1/32 dev plat", "ip link set plat up"):
            sh(x, "fw")
        commit(change)
        os.makedirs(os.path.dirname(place), exist_ok=True)
        shutil.copy(f"{tmp}/root{place}", place)
        places = json.load(open(place))
        for n in ("web", "db", "other", "near"):
            pod = "virt-launcher-near-abcde" if n == "near" else n + "-0"
            sh(f"ip netns del app-{n}", check=False)
            sh(f"ip netns add app-{n}")
            sh("ip link set lo up", f"app-{n}")
            plugin("ADD", pod, f"app-{n}")
            if n == "near":  # KubeVirt gives the machine an address of its own behind this cable
                sh(f"ip link set eth0 address {places['virt-launcher-near']['mac']}", "app-near")
            mine.append(listen(f"app-{n}", 80, f"listen-app-{n}"))
        for n in ("web", "near"):
            assert seen_as(f"app-{n}", "203.0.113.1", 80) == "203.0.113.2", f"{n} does not reach the internet"
        assert seen_as("app-web", apps["db"], 80) == apps["web"], "the parts of a project do not reach each other"
        assert seen_as("fw", apps["other"], 80) == "172.30.9.1", "the firewall does not reach it"
        for a, b in (("web", "other"), ("other", "db"), ("other", "near"), ("near", "web")):
            assert not reaches(f"app-{a}", apps[b]), f"{a} reaches {b} without a policy"
        # A policy to the firewall does not open Kubernetes. One for the management ports does open those.
        mine.append(listen("fw", 6443, "listen-kubernetes"))
        # With and without the port, as 443 leads to the web interface too.
        def manages():
            return [p for p in (443, 4443) if reaches("app-other", "172.30.9.1", p)]
        assert not manages(), "the web interface is open for apps"
        commit(lambda c: c["policies"].extend([{"name": "apps-inside", "from": "apps9", "to": "apps9", "services": ["http"], "action": "allow"},
                                              {"name": "apps-firewall", "from": "apps9", "to": "firewall", "action": "allow"}]))
        assert seen_as("app-other", apps["db"], 80) == apps["other"], "a policy does not let apps reach each other"
        assert manages() == [443, 4443], "the policy for the web interface has no effect"
        assert not reaches("app-other", "198.18.0.1", 6443), "an app reaches Kubernetes"
        # What the zone may use is not for apps.
        commit(lambda c: (c["policies"].pop(), next(z for z in c["zones"] if z["name"] == "apps9").update(access=["dns", "https", "ping"])))
        assert pings("app-other", "172.30.9.1") and not manages(), "an app gets the access of administrators"

        # Another address, hardware address or answer than its own leads nowhere.
        sh(f"ip addr add {apps['db']}/24 dev eth0", "app-near")
        assert sh(f"nc -w 2 -s {apps['db']} 203.0.113.1 80", "app-near", check=False).stdout == "", "it uses the address of another app"
        sh("arping -U -c 2 -I eth0 " + apps["db"], "app-near", check=False)
        assert seen_as("fw", apps["db"], 80) == "172.30.9.1", "it took the address of another app"
        sh(f"ip addr del {apps['db']}/24 dev eth0", "app-near")
        assert seen_as("app-near", "203.0.113.1", 80) == "203.0.113.2"
        sh("ip link set eth0 address 02:00:00:00:00:77", "app-near")
        sh("ip route replace default via 172.30.9.1", "app-near")
        assert not reaches("app-near", "203.0.113.1"), "it took another hardware address"
        plugin("DEL", "virt-launcher-near-abcde", "app-near")

        # Nobody else waits when an app opens connections without end.
        sh(f"timeout 20 {sys.executable} -c \"import socket\nx=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\nfor i in range(60000):\n x.sendto(b'x',('203.0.113.'+str(1+i%2*6),1+i))\"", "app-web", check=False)
        count = int(sh("cat /proc/sys/net/netfilter/nf_conntrack_count", "fw").stdout)
        assert count < 15000, f"an app made {count} connections"
        assert seen_as("lan", "203.0.113.1", 80) == "203.0.113.2"
    finally:
        for p in mine:
            p.terminate()
        for n in ("web", "db", "other", "near"):
            sh(f"ip netns del app-{n}", check=False)
        for x in ("apps9", "plat"):
            sh(f"ip link del {x}", "fw", check=False)
        if os.path.exists(place):
            os.remove(place)
        if not there:
            shutil.rmtree("/etc/kvguard", ignore_errors=True)
        if api("GET", "/config/running") != before:
            commit(lambda c: (c.clear(), c.update(before)))


def t_published_app():
    "an app takes its addresses from the plan, and the reverse proxy offers it under a name"
    before = api("GET", "/config/running")
    edit(lambda c: c.update(subnets=[{"name": "home", "prefix": "10.60.0.0/16"}]))
    a = api("POST", "/container-apps/ntfy/install", {"publish": {"hostName": "push.example.test", "from": ["inside", "outside"]}})
    assert not a["draft"]["problems"], a["draft"]["problems"]
    assert a["web"] == "http://push.example.test", a["web"]
    config = a["draft"]["config"]
    planned = {x["name"]: x["address"] for x in config["allocations"]}
    assert planned["ntfy"].startswith("10.60.0.") and planned["ntfy-web"].startswith("10.60.0."), planned
    # Nothing starts containers here, so an address and a web server stand for it.
    sh("ip netns del app", check=False)
    sh("ip netns add app")
    mine = []
    try:
        for x in ("ip link add apps type bridge", "ip link set apps up", "ip link add a0 type veth peer name eth0 netns app", "ip link set a0 master apps up", "ip addr add 10.60.0.1/24 dev apps", f"ip addr add {planned['ntfy-web']}/32 dev apps"):
            sh(x, "fw")
        for x in (f"ip addr add {planned['ntfy']}/24 dev eth0", "ip link set eth0 up", "ip route add default via 10.60.0.1"):
            sh(x, "app")
        mine.append(web_server("app", 80, "push"))
        api("POST", "/config/commit", {"revision": a["draft"]["revision"], "confirmMinutes": 0})
        mine.append(start_proxy()[0])
        mine.append(dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq"))
        name = lambda: sh("dig +short +time=1 +tries=1 @192.168.1.1 push.example.test", "lan", check=False).stdout.strip()
        wait(lambda: name() == planned["ntfy-web"], "the name of the app")
        get = lambda ns, at, host="push.example.test": sh(f"curl -s -m 4 --resolve {host}:80:{at} http://{host}/", ns, check=False).stdout
        wait(lambda: '"push"' in get("lan", planned["ntfy-web"]), "the app inside", 20)
        assert '"push"' in get("wan", "203.0.113.2"), "the app from the internet"
        assert '"push"' not in get("lan", planned["ntfy-web"], "other.example.test"), "another name"
        for ns, at in (("guest", planned["ntfy-web"]), ("lan", planned["ntfy"]), ("guest", planned["ntfy"])):
            assert '"push"' not in get(ns, at), f"{ns} reaches {at}"
        d = api("DELETE", "/installed-apps/ntfy")
        left = json.dumps(d["config"])
        assert "ntfy" not in left and "push.example" not in left and planned["ntfy-web"] not in left, "the app left something behind"
        api("POST", "/config/commit", {"revision": d["revision"], "confirmMinutes": 0})
        assert not get("wan", "203.0.113.2")
    finally:
        for p in mine:
            p.terminate()
        sh("ip link del apps", "fw", check=False)
        sh("ip netns del app", check=False)
        commit(lambda c: (c.clear(), c.update(before)))


def t_kubernetes_file():
    "services and ingresses of a Kubernetes file use the load balancer and the reverse proxy"
    before = api("GET", "/config/running")
    text = """
kind: Deployment
metadata: { name: shop }
spec: { template: { metadata: { labels: { app: shop } }, spec: { containers: [{ name: shop, image: docker.io/library/nginx:1.29, ports: [{ name: web, containerPort: 8000 }] }] } } }
---
kind: Deployment
metadata: { name: shop-old }
spec: { template: { metadata: { labels: { app: shop } }, spec: { containers: [{ name: shop-old, image: docker.io/library/nginx:1.28, ports: [{ name: web, containerPort: 8000 }] }] } } }
---
kind: Service
metadata: { name: front }
spec: { type: LoadBalancer, selector: { app: shop }, ports: [{ port: 81, targetPort: web }] }
---
kind: Service
metadata: { name: names }
spec: { type: LoadBalancer, loadBalancerIP: 192.168.1.61, selector: { app: shop }, ports: [{ port: 82, targetPort: web }] }
---
kind: Ingress
metadata: { name: shop }
spec: { rules: [{ host: shop.example.test, http: { paths: [{ path: /, backend: { service: { name: front, port: { number: 81 } } } }] } }] }
"""
    a = api("POST", "/kubernetes-files", {"text": text, "from": ["inside"]})
    config = a["draft"]["config"]
    assert not a["draft"]["problems"], a["draft"]["problems"]
    planned = {x["name"]: x["address"] for x in config["allocations"]}
    bridge = next(x for x in config["subnets"] if x["name"] == "apps")["prefix"].replace(".0/", ".1/")
    mine = []
    sh("ip netns del app", check=False)
    sh("ip netns add app")
    try:
        for x in ("ip link add apps type bridge", "ip link set apps up", "ip link add a0 type veth peer name eth0 netns app", "ip link set a0 master apps up", f"ip addr add {bridge} dev apps", f"ip addr add {planned['front-lb']}/32 dev apps", f"ip addr add {planned['shop-web']}/32 dev apps", "ip addr add 192.168.1.61/32 dev lan0"):
            sh(x, "fw")
        for n in ("shop", "shop-old"):
            sh(f"ip addr add {planned[n]}/24 dev eth0", "app")
        for x in ("ip link set eth0 up", f"ip route add default via {bridge.split('/')[0]}"):
            sh(x, "app")
        # Both programs are in one place, so each answers with the address it was asked at.
        mine.append(spawn([sys.executable, "-c", "import http.server as h\nclass H(h.BaseHTTPRequestHandler):\n def do_GET(s):\n  b=s.connection.getsockname()[0].encode(); s.send_response(200); s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)\nh.ThreadingHTTPServer(('',8000),H).serve_forever()"], "app", "web-shop"))
        api("POST", "/config/commit", {"revision": a["draft"]["revision"], "confirmMinutes": 0})
        mine.append(start_proxy()[0])
        get = lambda ns, url, more="": sh(f"curl -s -m 4 {more} {url}", ns, check=False).stdout
        both = {planned["shop"], planned["shop-old"]}
        for at in (f"http://{planned['front-lb']}:81", "http://192.168.1.61:82"):
            wait(lambda: get("lan", at) in both, f"the service at {at}", 20)
            assert {get("lan", at) for _ in range(6)} == both, f"{at} does not share the work"
            assert not get("guest", at), f"guests reach {at}"
        name = f"--resolve shop.example.test:80:{planned['shop-web']}"
        assert get("lan", "http://shop.example.test/", name) in both, "the ingress"
        assert get("lan", f"http://{planned['shop-web']}/") not in both, "another name"
        d = api("POST", "/kubernetes-files", {"text": text, "remove": True})["draft"]
        left = json.dumps([d["config"].get(k) for k in ("containers", "policies", "serverPools", "allocations", "addresses", "dns", "services")])
        assert "shop" not in left and "front" not in left, left
    finally:
        for p in mine:
            p.terminate()
        sh("ip link del apps", "fw", check=False)
        sh("ip addr del 192.168.1.61/32 dev lan0", "fw", check=False)
        sh("ip netns del app", check=False)
        edit(lambda c: (c.clear(), c.update(before)))
        api("POST", "/config/commit", {"revision": api("GET", "/config/draft")["revision"]}, want=(200, 409))


def t_nat_conditions():
    "NAT asks for the source, the destination and the service, with objects"
    before = json.loads(json.dumps(api("GET", "/config/running")))
    def f(c):
        c["addresses"] += [{"name": "seven", "type": "static", "values": ["198.51.100.7"]}, {"name": "wan-host", "type": "dynamic"}]
        c["services"].append({"name": "two", "protocol": "tcp", "ports": ["8443", "9100-9101"]})
        c["policies"] = [{"name": "seven", "from": "", "to": "outside", "destinations": ["seven"], "action": "continue", "sender": {"use": "keep"}},
                         {"name": "limited", "from": "outside", "sources": ["wan-host"], "services": ["two"], "action": "continue", "sendTo": {"address": "192.168.1.10"}},
                         *(p for p in c["policies"] if p["name"] not in ("web", "alt")),
                         {"name": "to-lan", "from": "outside", "to": "inside", "action": "allow"}]
    commit(f)
    assert seen_as("lan", "198.51.100.7", 80) == "192.168.1.10", "the exception"
    assert seen_as("lan", "198.51.100.8", 80) == "203.0.113.2", "the rule below"
    assert not reaches("wan", "203.0.113.2", 8443), "an object without contents let somebody in"
    api("PUT", "/objects/wan-host/entries", {"entries": ["203.0.113.1"]})
    assert reaches("wan", "203.0.113.2", 8443), "the sender in the object"
    def back(c): c.clear(); c.update(before)
    commit(back)


def t_school_days():
    "a rule set, a policy that only logs and one with hours: children reach the school always and the rest until their time is over"
    before = api("GET", "/config/running")
    # The hours end with a full minute that is far enough away for what comes before.
    end = (int(time.time()) + 25) // 60 * 60 + 60
    clock = lambda at: time.strftime("%H:%M", time.gmtime(at))
    def f(c):
        c["system"]["timezone"] = "UTC"
        c["policies"] = [p for p in c["policies"] if p["from"] != "guest"]
        c["services"].append({"name": "echo", "protocol": "tcp", "ports": ["5001"]})
        c["addresses"].append({"name": "school", "type": "static", "values": ["198.51.100.7"]})
        c["timeRanges"] = [{"name": "free-time", "periods": [{"name": "now", "start": clock(end - 3600), "end": clock(end)}]}]
        c["ruleSets"] = [{"name": "learning", "policies": [{"name": "school", "destinations": ["school"], "action": "allow"}]}]
        here = {"from": "guest", "to": "outside"}
        c["policies"] += [{**here, "name": "watch", "action": "continue", "log": True, "logKeyword": "homework"},
                          {**here, "name": "always", "action": "apply", "ruleSet": "learning"},
                          {**here, "name": "free", "action": "allow", "services": ["web", "echo"], "during": ["free-time"]}]
        c["standards"] = (c.get("standards") or []) + [{**here, "name": "refused", "logKeyword": "too-late"}]
    commit(f)
    echo()
    code = "import socket,time\ns=socket.create_connection(('%s',5001),5)\ns.settimeout(4)\nfor n in range(10**6):\n s.sendall(b'x'); assert s.recv(1); n==20 and print('open',flush=True); time.sleep(.02)"
    talks = {a: subprocess.Popen(["ip", "netns", "exec", "guest", sys.executable, "-c", code % a], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) for a in ("198.51.100.7", "203.0.113.1")}
    try:
        for a, p in talks.items():
            assert p.stdout.readline() == "open\n", a
        assert reaches("guest", "203.0.113.1", 80) and not reaches("guest", "203.0.113.1", 8080), "the services of the free time"
        assert reaches("guest", "198.51.100.7", 8080), "the rule set allows everything to the school"
        log = lambda word: api("GET", "/events?search=keyword:" + word)
        seen = wait(lambda: [e for e in log("homework") if e.get("destination") == "203.0.113.1" and e.get("destinationPort") == 80], "the entry of the policy that only logs")
        assert seen[0]["action"] == "continue" and seen[0]["policy"] == "watch", seen[0]
        assert wait(lambda: [e for e in log("too-late") if e.get("destinationPort") == 8080], "the entry of what is blocked"), "no entry"
        m = {p["name"]: p["matches"] for p in api("GET", "/status/policies")}
        assert m["always.school"] >= 2 and m["watch"] >= 4 and m["free"] >= 2, m
        assert time.time() < end, "this machine is too slow for the test"

        time.sleep(max(0, end - time.time()))
        wait(lambda: not reaches("guest", "203.0.113.1", 80, timeout=1), "the end of the free time", 10)
        assert talks["203.0.113.1"].wait(40) != 0, "a connection went on after the free time"
        assert talks["198.51.100.7"].poll() is None and reaches("guest", "198.51.100.7", 80), "the school is gone too"
    finally:
        for p in talks.values():
            p.kill(); p.wait()
        commit(lambda c: (c.clear(), c.update(before)))


def t_object_names():
    "an object stands for the address of a gateway and of a server, and a change of it reaches both"
    before = json.loads(json.dumps(api("GET", "/config/running")))
    def f(c):
        c["addresses"] += [{"name": "inner", "type": "static", "values": ["192.168.1.10"]}, {"name": "next-hop", "type": "static", "values": ["203.0.113.1"]}]
        c["routes"].append({"destination": "10.77.0.0/16", "gateway": "next-hop"})
        c["policies"] = [p for p in c["policies"] if p["name"] not in ("web", "alt")]
        c["policies"].append({"name": "named", "from": "outside", "services": ["alt-https"], "action": "allow", "sendTo": {"address": "inner"}})
    commit(f)
    assert reaches("wan", "203.0.113.2", 8443), "the port forward to the object"
    assert api("GET", "/config/running")["policies"][-1]["sendTo"]["address"] == "inner", "the configuration lost the name"
    def g(c): next(a for a in c["addresses"] if a["name"] == "inner")["values"] = ["192.168.1.99"]
    commit(g)
    assert not reaches("wan", "203.0.113.2", 8443), "the port forward still goes to the old address"
    def back(c): c.clear(); c.update(before)
    commit(back)


def t_rename():
    "a zone and an object with new names keep working everywhere, without touching what uses them"
    before = json.loads(json.dumps(api("GET", "/config/running")))
    def f(c):
        c["addresses"].append({"name": "inner", "type": "static", "values": ["192.168.1.10"]})
        c["policies"] = [p for p in c["policies"] if p["name"] not in ("web", "alt")]
        c["policies"].append({"name": "named", "from": "outside", "services": ["alt-https"], "action": "allow", "sendTo": {"address": "inner"}})
    commit(f)
    assert reaches("wan", "203.0.113.2", 8443), "the port forward to the object"
    def g(c):
        next(a for a in c["addresses"] if a["name"] == "inner")["name"] = "nas-box"
        next(z for z in c["zones"] if z["name"] == "outside")["name"] = "internet"
    commit(g)
    p = api("GET", "/config/running")["policies"][-1]
    assert (p["from"], p["sendTo"]["address"]) == ("internet", "nas-box"), p
    assert reaches("wan", "203.0.113.2", 8443), "the port forward after the new names"
    assert reaches("lan", "203.0.113.1", 80), "the way out after the new name of the zone"
    def back(c): c.clear(); c.update(before)
    commit(back)
    assert any(z["name"] == "outside" for z in api("GET", "/config/running")["zones"]), "the old name is not back"


def t_objects():
    "groups, ranges and exclusion order decide by address"
    def f(c):
        c["addresses"] += [{"name": "one", "type": "static", "values": ["198.51.100.5-198.51.100.7"]},
                           {"name": "bad", "type": "dynamic"},
                           {"name": "blocked", "type": "group", "members": ["one", "bad"]}]
        c["policies"].insert(0, {"name": "block", "from": "inside", "to": "outside", "destinations": ["blocked"], "action": "reject"})
    commit(f)
    assert not reaches("lan", "198.51.100.7") and reaches("lan", "198.51.100.8") and reaches("lan", "203.0.113.1")
    # Both servers are in networks for documentation, which every firewall knows.
    for known, open in ("private-networks", True), ("documentation", False):
        commit(lambda c: c["policies"][0].update(destinations=[known]))
        assert reaches("lan", "203.0.113.1") == open, known
    commit(lambda c: c["policies"][0].update(destinations=["blocked"]))


def t_address_plan():
    "subnets and addresses planned once decide in policies, DHCP and DNS"
    before = api("GET", "/config/running")
    def f(c):
        next(i for i in c["interfaces"] if i["name"] == "guest20")["addresses"] = ["guests"]
        c["subnets"] = [{"name": "guests", "prefix": "192.168.20.0/24"}, {"name": "shops", "prefix": "198.51.100.0/24"}]
        c["allocations"] = [{"name": "guest-dhcp", "subnet": "guests", "address": "192.168.20.150-192.168.20.159", "use": "dhcp"},
                            {"name": "shop", "subnet": "shops", "address": "198.51.100.8"}]
        c["dhcp"] = [d for d in c["dhcp"] if d["interface"] != "guest20"] + [{"interface": "guest20", "start": "", "end": ""}]
        c["policies"].insert(0, {"name": "no-shop", "from": "inside", "to": "outside", "destinations": ["shop"], "action": "reject"})
    commit(f)
    p = None
    try:
        assert not reaches("lan", "198.51.100.8") and reaches("lan", "203.0.113.1"), "the planned address does not decide in the policy"
        def moved(c):
            c["allocations"][1]["address"] = "198.51.100.9"
        commit(moved)
        assert reaches("lan", "198.51.100.8"), "the policy did not follow the address"
        commit(lambda c: c["policies"][0].update(destinations=["shops"]))
        assert not reaches("lan", "198.51.100.8") and reaches("lan", "203.0.113.1"), "the subnet does not decide in the policy"
        p = dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq")
        wait(lambda: sh("dig +short +time=1 +tries=1 @192.168.20.1 shop", "guest", check=False).stdout.strip() == "198.51.100.9", "the name of the planned address")
        got = lease("guest", "v20")
        assert "bound to 192.168.20.15" in got, got[-300:]
        # The guest at .10 and the one at .13 are not in the plan. The second never talked to
        # the firewall, so only asking the network finds it.
        sh("ip addr add 192.168.20.13/32 dev v20", "guest")
        assert "192.168.20.13 " not in sh("ip neigh", "fw").stdout
        user = api("GET", "/status/address-user?address=192.168.20.13")
        assert user.get("mac") and user["interface"] == "guest20", user
        assert not api("GET", "/status/address-user?address=192.168.20.14"), "nobody has this address"
        free = api("POST", "/tools/free-address", {"subnet": "guests", "count": 80})["address"]
        assert free == "192.168.20.14-192.168.20.93", free
    finally:
        sh("ip addr del 192.168.20.13/32 dev v20", "guest", check=False)
        if p:
            p.terminate()
        edit(lambda c: (c.clear(), c.update(before)))
        api("POST", "/config/commit", {"revision": api("GET", "/config/draft")["revision"]})
    assert reaches("lan", "198.51.100.8")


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
    admin = lambda ns, a: reaches(ns, a, 4443, timeout=1)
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
    metric = lambda gw: open(f"{tmp}/root/etc/systemd/network/10-kvguard-wan0.network").read().split(f"Gateway={gw}\n")[1].split("[")[0].strip()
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


def t_switch():
    "what is turned off has no effect, and a monitor turns it on and off again without touching the draft"
    policy = lambda c: next(p for p in c["policies"] if p["name"] == "backup")
    route = lambda c: next(r for r in c["routes"] if r["destination"] == "198.51.100.200/32")
    def f(c):
        c["policies"].insert(0, {"name": "backup", "from": "inside", "to": "outside", "destinations": ["spare"], "action": "reject", "disabled": True})
        c["addresses"].append({"name": "spare", "type": "static", "values": ["198.51.100.8"]})
        c["routes"].append({"destination": "198.51.100.200/32", "gateway": "203.0.113.1", "disabled": True})
        c["actions"] = [{"name": "backup-on", "type": "turn-on", "kind": "policy", "item": "backup"},
                        {"name": "backup-off", "type": "turn-off", "kind": "policy", "item": "backup"}]
        c["monitors"] = [{"name": "service", "type": "tcp", "target": "203.0.113.1", "port": 8115, "interface": "wan0", "intervalSeconds": 2,
                          "failures": 2, "onDown": ["backup-on"], "onUp": ["backup-off"]}]
    network = lambda: open(f"{tmp}/root/etc/systemd/network/10-kvguard-wan0.network").read()
    listen("wan", 8115, "switching")
    service = procs[-1]
    commit(f)
    wait(lambda: api("GET", "/status/monitors")[0]["tested"], "the first test", 30)
    assert reaches("lan", "198.51.100.8") and "198.51.100.200" not in network() and api("GET", "/status/switched") == []
    commit(lambda c: route(c).update(disabled=None))
    assert "198.51.100.200" in network()
    # Somebody works on something else meanwhile.
    edit(lambda c: c["addresses"].append({"name": "unfinished", "type": "static", "values": ["192.0.2.77"]}))
    unfinished = lambda c: any(a["name"] == "unfinished" for a in c["addresses"])
    before = api("GET", "/config/history")[0]["version"]
    service.terminate(); service.wait()
    wait(lambda: not reaches("lan", "198.51.100.8", timeout=1), "the policy to be turned on", 60)
    st = wait(lambda: api("GET", "/status/switched"), "what was switched", 10)
    assert [(s["path"], s["on"], s["by"]) for s in st] == [(["policies", "backup"], True, "monitor service")], st
    d, last = api("GET", "/config/draft")["config"], api("GET", "/config/history")[0]
    assert unfinished(d) and not policy(d).get("disabled"), policy(d)
    assert last["version"] == before + 1 and last["user"] == "monitor service" and last["comment"] == "Turned on policy backup", last
    assert not unfinished(api("GET", "/config/running"))
    listen("wan", 8115, "switching")
    wait(lambda: reaches("lan", "198.51.100.8", timeout=1), "the policy to be turned off", 60)
    wait(lambda: api("GET", "/status/switched") == [], "nothing to be switched", 10)
    def undo(c):
        c["policies"].remove(policy(c)); c["routes"].remove(route(c))
        c["addresses"] = [a for a in c["addresses"] if a["name"] not in ("spare", "unfinished")]
        c["monitors"] = c["actions"] = None
    commit(undo)


def t_watchdog():
    "a rule of the watchdog repairs what stopped, gives up after its attempts, and sees when it works again"
    def f(c):
        c["addresses"].append({"name": "stopped", "type": "dynamic"})
        c["actions"] = [{"name": "raise", "type": "add-address", "object": "stopped", "address": "198.51.100.8"}]
        c["watchdog"] = {"rules": [{"name": "service", "check": "tcp", "target": "203.0.113.1", "port": 8114, "interface": "wan0", "intervalSeconds": 2, "failures": 2,
                                    "action": "run-actions", "run": ["raise"], "attempts": 2, "waitSeconds": 10}]}
        c["policies"].insert(0, {"name": "stopped", "from": "inside", "to": "outside", "destinations": ["stopped"], "action": "reject"})
    listen("wan", 8114, "watched")
    service = procs[-1]
    rule = lambda: api("GET", "/status/watchdog")["rules"][0]
    commit(f)
    wait(lambda: rule()["state"] == "good", "the first test", 30)
    assert reaches("lan", "198.51.100.8") and rule()["attempts"] == 0
    service.terminate(); service.wait()
    wait(lambda: rule()["attempts"] == 1, "the repair", 30)
    wait(lambda: not reaches("lan", "198.51.100.8", timeout=1), "what the repair does", 20)
    wait(lambda: rule()["state"] == "gave-up", "the end of the attempts", 70)
    assert rule()["attempts"] == 2 and api("GET", "/status/watchdog")["hang"]["state"] == "off"
    listen("wan", 8114, "watched")
    wait(lambda: rule()["state"] == "good", "the service to work again", 30)
    def undo(c):
        c["policies"] = [p for p in c["policies"] if p["name"] != "stopped"]
        c["watchdog"] = c["actions"] = None
    commit(undo)


def t_incidents():
    "a commit that breaks something is found as the probable cause, and its incident ends after the way back"
    c0 = api("GET", "/config/running")
    listen("wan", 8116, "observed")
    service = procs[-1]
    def f(c):
        c["incidents"] = {"enabled": True}
        c["monitors"] = [{"name": "observed", "type": "tcp", "target": "203.0.113.1", "port": 8116, "interface": "wan0", "intervalSeconds": 2, "failures": 2}]
    found = lambda: [i for i in api("GET", "/status/incidents")["incidents"] if "observed" in i["title"]]
    try:
        commit(f)
        wait(lambda: api("GET", "/status/monitors")[0]["tested"] and api("GET", "/status/incidents")["enabled"], "the first test", 40)
        good = api("GET", "/config/history")[0]["version"]
        assert api("GET", "/status/monitors")[0]["up"] and not found()
        commit(lambda c: c["monitors"][0].update(port=8117))
        commit(lambda c: c["incidents"].update(sensitivity="high")) # has nothing to do with it
        wait(found, "the incident", 40)
        i = found()[0]
        assert i["state"] == "open" and i["decision"] == "alert" and i["commit"]["related"] and i["commit"]["previous"] == good, i
        api("PUT", f"/status/incidents/{i['id']}/verdict", {"verdict": "real"})
        commit(lambda c: c["monitors"][0].update(port=8116))
        wait(lambda: not found()[0]["signals"][0]["active"], "the end of the signal", 40)
        assert found()[0]["verdict"] == "real"
    finally:
        service.terminate(); service.wait()
        def undo(c):
            c["incidents"], c["monitors"] = c0.get("incidents"), c0.get("monitors")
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


def t_threats():
    "listed addresses reach nobody and nobody reaches them, also in connections that began before"
    def f(c):
        c["addresses"] += [{"name": "evil", "type": "dynamic"}, {"name": "friend", "type": "static", "values": ["198.51.100.7"]}]
        c["threatBlocking"] = {"enabled": True, "zones": ["outside"], "lists": ["evil"], "exceptions": ["friend"]}
        # Earlier tests leave a policy that rejects one of these addresses.
        c["policies"].insert(0, {"name": "anywhere", "from": "inside", "to": "outside", "action": "allow"})
        next(z for z in c["zones"] if z["name"] == "outside")["access"] = ["ping"]
    commit(f)
    from_evil = lambda ip="198.51.100.8": pings("wan", f"-I {ip} 203.0.113.2")
    assert reaches("lan", "198.51.100.8") and from_evil()
    server = spawn(["iperf3", "-s", "-1", "-p", "5201"], "wan", "iperf-server")
    wait(lambda: ":5201" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
    p = spawn(["iperf3", "-c", "198.51.100.8", "-t", "60", "-b", "10M"], "lan", "iperf-client")
    wait(lambda: "dport=5201" in sh("conntrack -L -p tcp --dport 5201", "fw").stdout, "a connection", 30)
    try:
        # A list with private networks must not cut anybody off.
        api("POST", "/objects/evil/entries", {"add": ["198.51.100.7", "198.51.100.8", "192.168.0.0/16"]})
        assert not reaches("lan", "198.51.100.8") and not from_evil()
        assert reaches("lan", "198.51.100.7") and from_evil("198.51.100.7") and reaches("lan", "203.0.113.1")
        port = lambda: next(iter(api("GET", "/status/threats")["ports"]), {})
        wait(lambda: port().get("early"), "the driver to take over", 20)
        wait(lambda: "dport=5201" not in sh("conntrack -L -p tcp --dport 5201", "fw").stdout, "the old connection to end", 20)
        sh("ping -q -c 200 -i 0.01 -W 1 -I 198.51.100.8 203.0.113.2", "wan", check=False)
        st = wait(lambda: (s := api("GET", "/status/threats"))["lists"][0]["packetsIn"] > 200 and s, "the count", 30)
        assert [d["address"] for d in st["devices"]] == ["192.168.1.10"], st
        rules = json.loads(sh("nft -j list counters table inet kvguard", "fw").stdout)["nftables"]
        slow = next(x["counter"]["packets"] for x in rules if x.get("counter", {}).get("name") == "threat_in_evil")
        assert slow < 100, f"the rules saw {slow} packets, so the driver did not drop them"
        ev = api("GET", "/events?kind=threat")
        assert {e["listed"] for e in ev} == {"source", "destination"}, ev
        assert all(e["list"] == "evil" for e in ev), ev
        # The live feed shows both directions, and lets the address through from there.
        feed = api("GET", "/status/threat-center/events?source=reputation&search=evil")
        assert {(t["remote"], t.get("outward", False), t["blocked"]) for t in feed} >= {("198.51.100.8", True, True), ("198.51.100.8", False, True)}, feed
        total = api("GET", "/status/threat-center")
        assert total["blocked"] >= 2 and "192.168.1.10" in [d["value"] for d in total["devices"]], total
        api("POST", "/threat-decisions", {"action": "allow", "about": "address", "value": "198.51.100.8"})
        wait(lambda: reaches("lan", "198.51.100.8") and from_evil(), "the allowed address", 20)
        found = api("GET", "/threat-lookup?value=198.51.100.8")
        assert (found["verdict"], found["by"], found["override"]["by"]) == ("allowed", "overrides", "root"), found
        commit(lambda c: c["threatBlocking"].update(overrides=[]))
        wait(lambda: not from_evil(), "the address to be blocked again", 20)
        found = api("GET", "/threat-lookup?value=http://198.51.100.8/x")
        assert (found["verdict"], found["by"], [m["entry"] for m in found["matches"] if m["list"] == "evil"]) == ("blocked", "evil", ["198.51.100.7-198.51.100.8"]) and found["hits"], found
        # A list that only writes to the log lets its traffic pass, also through the driver.
        commit(lambda c: c["threatBlocking"].update(rules=[{"list": "evil", "action": "log"}]))
        wait(lambda: from_evil() and reaches("lan", "198.51.100.8"), "the traffic to pass", 20)
        wait(lambda: any(not t["blocked"] for t in api("GET", "/status/threat-center/events?source=reputation&blocked=false")), "the log of it", 20)
        # Only one way.
        commit(lambda c: c["threatBlocking"].update(rules=[{"list": "evil", "direction": "in"}]))
        wait(lambda: not from_evil() and reaches("lan", "198.51.100.8"), "only senders to be blocked", 20)
        # An exception for this list, and one that ends by itself.
        commit(lambda c: c["threatBlocking"].update(rules=[], overrides=[{"value": "198.51.100.8", "action": "allow", "lists": ["evil"]}]))
        wait(lambda: from_evil() and reaches("lan", "198.51.100.8"), "the address to pass this list", 20)
        end = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 12))
        commit(lambda c: c["threatBlocking"].update(lists=[], overrides=[{"value": "198.51.100.8/32", "action": "block", "until": end, "reason": "test"}]))
        assert not from_evil() and not reaches("lan", "198.51.100.8")
        wait(lambda: from_evil() and reaches("lan", "198.51.100.8"), "the entry to end", 40)
        commit(lambda c: c["threatBlocking"].update(lists=["evil"], overrides=[]))
        wait(lambda: not from_evil(), "the list to block again", 20)
        commit(lambda c: next(i for i in c["interfaces"] if i["name"] == "wan0").update(xdp="off"))
        wait(lambda: not api("GET", "/status/threats")["ports"], "the driver to stop", 20)
        assert not from_evil() and from_evil("198.51.100.7")
    finally:
        p.terminate(); server.terminate()
        commit(lambda c: (c.pop("threatBlocking"), c["policies"].pop(0), c.update(addresses=[a for a in c["addresses"] if a["name"] not in ("evil", "friend")]),
                          next(z for z in c["zones"] if z["name"] == "outside").update(access=[])))
    assert from_evil() is False and reaches("lan", "198.51.100.8")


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
        c["policies"].insert(0, {"name": "dad-only", "from": "inside", "to": "guest", "users": ["dad"], "services": ["http", "long"], "action": "allow"})
        c["services"] = (c.get("services") or []) + [{"name": "long", "protocol": "tcp", "ports": ["7300"]}]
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
    # A connection that goes on for long ends too, and does not come back.
    spawn([sys.executable, "-c", "import socket\ns,_=socket.create_server(('',7300)).accept()\nwhile s.recv(99): pass"], "guest", "long-server")
    wait(lambda: ":7300" in sh("ss -ltn", "guest").stdout, "the server")
    spawn([sys.executable, "-c", "import socket,time\ns=socket.create_connection(('192.168.20.10',7300))\nwhile 1: s.sendall(b'x');time.sleep(0.3)"], "lan", "long")
    lasting = lambda: any("ESTABLISHED" in l or "OFFLOAD" in l for l in sh("conntrack -L -p tcp -s 192.168.1.10 -d 192.168.20.10 --dport 7300", "fw", check=False).stdout.splitlines())
    wait(lasting, "a long connection")
    time.sleep(3)
    assert lasting(), "the connection of a user with access ended"
    commit(off)
    assert not reaches("lan", "192.168.20.10"), "a disabled user still matches"
    wait(lambda: not lasting(), "the connection of a disabled user to end", 15)
    time.sleep(3)
    assert not lasting(), "the connection of a disabled user came back"
    def gone(c):
        c["policies"] = [p for p in c["policies"] if not p.get("users")]
        c["services"] = [s for s in c["services"] if s["name"] != "long"]
        c["devices"] = [d for d in c["devices"] if d["name"] != "tablet"]
    commit(gone)


def guest_address(a=None):
    """gives the device in guest20 its own hardware address, or the one back that it was made with.

    That one is also the address of the computer in lan0, so both are one device on two networks."""
    a = a or sh("cat /sys/class/net/trunk/address", "lan").stdout.strip()
    sh(f"ip link set v20 address {a}", "guest")
    sh("ip neigh flush dev guest20", "fw", check=False)
    return a


def t_switches():
    "a switch is checked and changed, gets new VLANs after the confirmation, and tells where devices are"
    before = api("GET", "/config/running")
    mac = lambda i, ns: sh(f"cat /sys/class/net/{i}/address", ns).stdout.strip()
    guest_address("02:aa:20:00:00:10")
    d = f"{tmp}/switch"
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=switch -keyout {d}.key -out {d}.pem")
    p = spawn([sys.executable, f"{os.path.dirname(os.path.abspath(__file__))}/fakeswitch.py", "8729", f"{d}.pem", f"{d}.key", mac("lan0", "fw") + "=ether1", mac("v20", "guest") + "=ether3"], "lan", "switch")
    there = lambda: json.loads(sh("curl -sk --noproxy 192.168.1.10 https://192.168.1.10:8729/all", "lan", check=False).stdout or "{}")
    vlans = lambda: [v["vlan-ids"] for v in there()["interface/bridge/vlan"]]
    entry = {"name": "office", "type": "mikrotik", "address": "192.168.1.10:8729", "username": "firewall", "password": "switch-password"}
    try:
        try:
            wait(there, "the switch", 20)
        except RuntimeError:
            raise RuntimeError("the switch does not answer: " + open(f"{tmp}/switch.log").read()[-300:] + sh("curl -skv --noproxy 192.168.1.10 https://192.168.1.10:8729/all 2>&1 | tail -3", "lan", check=False).stdout)
        # It is checked before the commit, and gets no password before its certificate is accepted.
        edit(lambda c: c.update(controllers=[entry]))
        s = api("POST", "/controllers/office/scan")
        assert not s["trusted"] and not s["findings"], s
        edit(lambda c: c["controllers"][0].update(certificate=s["certificate"]))
        found = {f["id"]: f for f in api("POST", "/controllers/office/scan")["findings"]}
        assert {"lldp", "vlan-20", "firewall-lldp-lan0"} <= {i for i, f in found.items() if f["advised"]}, found
        assert vlans() == [], "the check changed something"
        done = api("POST", "/controllers/office/changes", {"changes": ["lldp", "vlan-20", "firewall-lldp-lan0"]})
        assert len(done) == 3 and all(r["done"] for r in done), done
        assert vlans() == ["20"] and "lldp" in there()["ip/neighbor/discovery-settings"]["protocol"]
        assert there()["ip/dns"]["servers"] == "8.8.8.8", "a setting that was not chosen changed"
        assert next(i for i in api("GET", "/config/draft")["config"]["interfaces"] if i["name"] == "lan0")["lldp"]
        # A new VLAN waits for the confirmation.
        def f(c):
            c["interfaces"].append({"name": "cameras", "type": "vlan", "parent": "lan0", "vlanId": 30, "mode": "static", "addresses": ["192.168.30.1/24"], "controllers": ["office"]})
        commit(f, confirmMinutes=2)
        state = lambda: api("GET", "/status/controllers")[0]
        wait(lambda: state()["state"] == "connected", "the connection to the switch", 20)
        time.sleep(1)
        assert vlans() == ["20"], "the VLAN is there before the confirmation"
        api("POST", "/config/confirm")
        wait(lambda: vlans() == ["20", "30"], "the VLAN on the switch", 45)
        guest = mac("v20", "guest")
        link = wait(lambda: next((x.get("link") for x in api("GET", "/status/devices") if x.get("mac") == guest), None), "the place of the device", 20)
        assert (link["equipment"], link["port"]) == ("office-switch", "ether3"), link
        box = state()["equipment"][0]
        m = api("GET", "/status/network-map")
        e = next((e for e in m["equipment"] if e["name"] == "office-switch"), {})
        assert e.get("root") == "lan0" and e.get("port") == "ether1" and e["sure"] and guest in e["devices"] and any(p["port"] == "lan0" and p["lldp"] for p in m["ports"]), m
        assert box["ports"][0].get("uplink"), "the port to the firewall can be changed"
        api("POST", "/controllers/office/port", {"equipment": box["mac"], "port": "ether3", "vlan": 20})
        assert there()["interface/bridge/port"][2]["pvid"] == "20"
        # Interfaces go on and off, by hand and by an action, which also restarts the switch.
        off = lambda name: next(i for i in there()["interface"] if i["name"] == name)["disabled"] == "yes"
        api("POST", "/controllers/office/interface", {"interface": "ether5", "enabled": False})
        assert off("ether5")
        api("POST", "/controllers/office/interface", {"interface": "ether1", "enabled": False}, want=(502,))  # the port to the firewall
        act = {"controller": "office"}
        commit(lambda c: c.update(actions=c.get("actions", []) + [act | {"name": "lte-off", "type": "device-interface-off", "deviceInterface": "lte1"}, act | {"name": "switch-reboot", "type": "device-reboot"}],
                                  schedules=c.get("schedules", []) + [{"name": "often", "everyMinutes": 1, "actions": ["lte-off", "switch-reboot"]}]))
        wait(lambda: off("lte1") and there()["reboots"]["count"] >= 1, "the action on the switch", 100)
        lte = wait(lambda: next((i for i in state()["interfaces"] if i["name"] == "lte1" and not i["enabled"]), None), "the state of the interface", 40)
        assert lte["switchedBy"] == "schedule often", lte
        commit(lambda c: c.update(actions=[a for a in c["actions"] if a.get("controller") != "office"], schedules=[s for s in c["schedules"] if s["name"] != "often"]))
        # The switch cuts off a device in quarantine, until its release.
        cut = lambda: {x["src-mac-address"].split("/")[0].lower() for x in there()["interface/bridge/filter"]}
        commit(lambda c: c.update(quarantine={"enabled": True, "zones": ["guest"]}))
        # The firewall also finds the hardware address of one that was quiet for long.
        sh("ip neigh flush dev guest20", "fw", check=False)
        assert api("POST", "/status/quarantine", {"address": "192.168.20.10", "text": "Looks odd"})["mac"] == guest
        time.sleep(6)
        assert not cut(), "blocked at the switch without being asked to"
        commit(lambda c: c["quarantine"].update(atSwitch=True))
        try:
            wait(lambda: cut() == {guest}, "the block at the switch", 30)
        except RuntimeError:
            raise RuntimeError(f"not blocked: {cut()}, {state()}, {api('GET', '/status/quarantine')}")
        api("DELETE", f"/status/quarantine/{guest}")
        wait(lambda: not cut(), "the release at the switch", 30)
    finally:
        p.kill()
        guest_address()
        commit(lambda c: (c.clear(), c.update(before)))


def t_devices():
    "devices are found and recognised, and a policy holds for all of a kind"
    before = api("GET", "/config/running")
    mac = guest_address("02:aa:20:00:00:10")
    here = lambda: next((d for d in api("GET", "/status/devices") if d.get("mac") == mac), {})
    def f(c):
        c["addresses"].append({"name": "android-phones", "type": "device", "kinds": ["phone"], "systems": ["android"]})
        c["policies"].insert(0, {"name": "no-phones", "from": "guest", "to": "outside", "sources": ["android-phones"], "action": "reject"})
    commit(f)
    assert reaches("guest", "203.0.113.1"), "an object that knows no device matches"
    try:
        wait(lambda: here().get("connected") and here()["zone"] == "guest" and "192.168.20.10" in here()["addresses"], "the device to be found", 30)
    except RuntimeError:
        raise RuntimeError(f"not found: {mac} in {api('GET', '/status/devices')}, neighbours {sh('ip neigh', 'fw').stdout}")
    # It asks for an address as an Android phone does.
    ask = r"""import socket,struct,sys
mac=bytes.fromhex(sys.argv[1].replace(':',''))
d=struct.pack('!BBBBIHH16x',1,1,6,0,7,0,0)+mac+bytes(202)+bytes([99,130,83,99,53,1,1,55,10,1,3,6,15,26,28,51,58,59,43,60,15])+b'android-dhcp-16'+b'\xff'
u=struct.pack('!HHHH',68,67,8+len(d),0)+d
h=struct.pack('!BBHHHBBH4s4s',69,0,20+len(u),1,0,64,17,0,bytes(4),b'\xff'*4)
n=sum(struct.unpack('!10H',h)); n=(n&65535)+(n>>16); h=h[:10]+struct.pack('!H',~n&65535)+h[12:]
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind(('v20',0)); s.send(b'\xff'*6+mac+b'\x08\x00'+h+u)"""
    open(f"{tmp}/ask.py", "w").write(ask)
    sh(f"{sys.executable} {tmp}/ask.py {mac}", "guest")
    wait(lambda: (here().get("kind"), here().get("system")) == ("phone", "android"), "the device to be recognised", 15)
    wait(lambda: not reaches("guest", "203.0.113.1", timeout=1), "the policy for its kind", 15)
    assert here()["objects"] == ["android-phones"]
    o = next(o for o in api("GET", "/objects") if o["name"] == "android-phones")
    assert o["live"] and o["hardware"] == [mac] and "192.168.20.10" in o["entries"], o
    # The rules know the device by its hardware address too, so by any IP address.
    sh("ip addr add 192.168.20.66/24 dev v20", "guest")
    try:
        assert sh("nc -s 192.168.20.66 -z -w 2 203.0.113.1 80", "guest", check=False).returncode, "gets through with another address"
    finally:
        sh("ip addr del 192.168.20.66/24 dev v20", "guest")
    # Somebody knows better.
    commit(lambda c: c["devices"].append({"name": "kitchen-screen", "macs": [mac], "kind": "tablet"}))
    wait(lambda: reaches("guest", "203.0.113.1", timeout=1), "the correction", 15)
    d = here()
    assert (d.get("kind"), d.get("detectedKind"), d.get("device")) == ("tablet", "phone", "kitchen-screen"), d
    m = api("GET", "/status/network-map")
    assert "wan0" in [x["interface"] for x in m["lines"]] and {"lan0", "guest20"} <= {x["interface"] for x in m["networks"]}, m
    # Follow a connection of the device.
    p = spawn([sys.executable, "-c", "import socket,time\nwhile 1:\n s=socket.create_connection(('203.0.113.1',80)); s.recv(99); time.sleep(0.2)"], "guest", "busy")
    try:
        wait(lambda: any(x["peer"] == "203.0.113.1" and x.get("port") == 80 for x in api("GET", f"/status/devices/traffic?device={mac}")), "its traffic", 15)
    finally:
        p.terminate()
    def undo(c): c.clear(); c.update(before)
    commit(undo)
    guest_address()


def t_telemetry():
    "log servers, flow collectors, SNMP and Prometheus learn what happened, and only who should"
    log, flows = f"{tmp}/syslog.txt", f"{tmp}/flows"
    os.makedirs(flows, exist_ok=True)
    receive = spawn([sys.executable, "-c", f"import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('',5514))\nwhile 1: open({log!r},'ab').write(s.recv(65535)+b'\\n')"], "lan", "syslog")
    ecs = f"{tmp}/ecs.txt"
    products = spawn([sys.executable, "-c", f"import socket\ns=socket.create_server(('',5140))\nwhile 1:\n c,_=s.accept()\n while b:=c.recv(65535): open({ecs!r},'ab').write(b)"], "lan", "siem")
    capture = spawn(["nfcapd", "-w", flows, "-p", "4739", "-t", "60"], "lan", "nfcapd")
    blob = spawn([sys.executable, "-c", "import socket\ns=socket.create_server(('',7100))\nwhile 1:\n c,_=s.accept();c.sendall(b'x'*30000000);c.close()"], "wan", "blob")
    wait(lambda: ":5514" in sh("ss -lun", "lan").stdout and ":4739" in sh("ss -lun", "lan").stdout and ":7100" in sh("ss -ltn", "wan").stdout, "the receivers", 30)
    password = "long-enough$1"
    before = sh("sysctl -n net.netfilter.nf_conntrack_acct", "fw").stdout
    def f(c):
        c["addresses"].append({"name": "watcher", "type": "static", "values": ["192.168.1.10"]})
        c["telemetry"] = {"logServers": [{"name": "logs", "host": "192.168.1.10", "port": 5514, "protocol": "udp", "kinds": ["policy", "audit", "connection"]},
                                           {"name": "elastic", "host": "192.168.1.10", "port": 5140, "protocol": "tcp", "format": "ecs", "kinds": ["policy", "audit", "connection"]}],
                          "flowCollectors": [{"name": "flows", "host": "192.168.1.10"}],
                          "snmp": {"enabled": True, "zones": ["inside"], "sources": ["watcher"], "users": [{"name": "mon", "password": password}]}}
    commit(f)
    assert "********" in json.dumps(api("GET", "/config/running")["telemetry"]), "the password is shown"
    state = lambda: {x["name"]: x for x in api("GET", "/status/telemetry")}
    wait(lambda: sh("sysctl -n net.netfilter.nf_conntrack_acct", "fw").stdout.strip() == "1", "the counting of traffic")
    try:
        assert reaches("guest", "203.0.113.1", 80)
        assert sh("nc -w 10 203.0.113.1 7100 < /dev/null | wc -c", "lan").stdout.strip() == "30000000"
        api("DELETE", "/status/connections")
        said = lambda: open(log).read() if os.path.exists(log) else ""
        wait(lambda: "policy=guest-web" in said() and " connection - " in said() and "destination_port=7100" in said(), "the log entries", 20)
        line = next(l for l in said().splitlines() if " connection - " in l and "destination_port=7100" in l)
        got = dict(w.split("=", 1) for w in line.split(" - ", 2)[2].split() if "=" in w)
        assert got["policy"] == "inside-to-internet" and got["source"] == "192.168.1.10" and got["in"] == "lan0" and got["out"] == "wan0", line
        assert int(got["bytes_received"]) >= 30000000, "the fast path was not counted: " + line
        assert " audit - " in said() and password not in said()
        entries = lambda: [json.loads(l) for l in open(ecs).read().split("\n")[:-1]] if os.path.exists(ecs) else []
        ended = lambda: next((e for e in entries() if e["event"]["code"] == "connection-end" and e["destination"].get("port") == 7100), None)
        wait(ended, "the entry for a SIEM product", 20)
        e = ended()
        assert e["source"]["nat"]["ip"] == "203.0.113.2" and e["observer"]["ingress"]["zone"] == "inside" and e["observer"]["egress"]["zone"] == "outside", e
        assert e["destination"]["bytes"] >= 30000000 and e["event"]["duration"] > 0 and e["rule"]["name"] == "inside-to-internet", e
        # With reports, it waits a moment for the name of the server.
        wait(lambda: any(e["event"]["code"] == "policy-allow" and e["rule"]["name"] == "guest-web" for e in entries()), "the policy of a connection")
        wait(lambda: state()["flows"]["sent"] >= 4, "the flow records")
        # Those can be of other connections. The one to port 7100 waits for the next packet, at most a second.
        time.sleep(3)
        capture.send_signal(signal.SIGTERM); capture.wait(20)
        out = sh(f"nfdump -R {flows} -q -o 'fmt:%sa %da %sp %dp %byt %in %out %nsa' 'port 7100'").stdout
        rows = [l.split() for l in out.splitlines() if l.strip()]
        down = [r for r in rows if r[2] == "7100"]; up = [r for r in rows if r[3] == "7100"]
        assert down and down[0][1] == "192.168.1.10" and "0" != down[0][-2], out
        assert up and up[0][0] == "192.168.1.10" and up[0][-1] == "203.0.113.2", out

        body = open(f"{tmp}/root/etc/kvguard/generated/snmpd.conf").read()
        open(f"{tmp}/snmpd.conf", "w").write(body)
        os.makedirs(f"{tmp}/snmp", exist_ok=True)
        snmpd = subprocess.Popen(["ip", "netns", "exec", "fw", "env", f"SNMP_PERSISTENT_DIR={tmp}/snmp", f"SNMPCONFPATH={tmp}/snmp", "MIBS=", "snmpd", "-f", "-Le", "-c", f"{tmp}/snmpd.conf", "-I", "-smux,mteTrigger,mteTriggerConf"], stdout=open(f"{tmp}/snmpd.log", "wb"), stderr=subprocess.STDOUT)
        procs.append(snmpd)
        ask = lambda ns, a, word, oid: sh(f"snmpwalk -v3 -l authPriv -u mon -a SHA-256 -A '{word}' -x AES -X '{word}' -t 1 -r 0 -On {a} {oid}", ns, check=False)
        names = ".1.3.6.1.2.1.31.1.1.1.1"
        wait(lambda: "wan0" in ask("lan", "192.168.1.1", password, names).stdout, "SNMP", 20)
        assert "lan0" not in ask("lan", "192.168.1.1", "wrong-password", names).stdout
        disks = ask("lan", "192.168.1.1", password, ".1.3.6.1.4.1.2021.9.1.2").stdout
        assert "/" in disks, "no disks: " + disks
        assert "kvguardd" not in ask("lan", "192.168.1.1", password, ".1.3.6.1.2.1.25.4").stdout, "shows what runs"
        for ns, a in (("guest", "192.168.20.1"), ("wan", "203.0.113.2")):
            assert "lan0" not in ask(ns, a, password, names).stdout, ns + " may ask"

        c = Unix("kvguard"); c.request("GET", "/api/v1/metrics"); r = c.getresponse(); text = r.read().decode()
        assert r.status == 200 and r.getheader("Content-Type").startswith("text/plain"), text
        assert 'ngfw_interface_up{interface="wan0",zone="outside"} 1' in text and 'ngfw_policy_connections_total{policy="guest-web"}' in text, text
    finally:
        def undo(c):
            c["telemetry"] = None
            c["addresses"] = [a for a in c["addresses"] if a["name"] != "watcher"]
        commit(undo)
        for p in (receive, products, capture, blob):
            p.terminate()
    assert api("GET", "/status/telemetry") == []
    wait(lambda: sh("sysctl -n net.netfilter.nf_conntrack_acct", "fw").stdout == before, "the setting to be put back")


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
                "policies": [{"name": "no-web", "from": "inside", "to": "outside", "services": ["http"], "action": "reject"}], "dns": {"domain": "global.example"}}}]}
        commit(serve)
        code = api("POST", "/central/invitations", {"name": "branch"})["code"]
        api("POST", "/central/join", {"code": code}, want=(422,), run="run2")  # the zone does not let it in yet
        commit(lambda c: c["zones"][0].update(access=(c["zones"][0].get("access") or []) + ["central"]))
        wait(lambda: reaches("branch", "203.0.113.2", 8444), "the server")
        assert not reaches("branch", "203.0.113.2", 4443), "central access opened the web interface too"
        api("POST", "/central/join", {"code": code}, run="run2")

        def branch_state():  # a server that just started has no list yet
            return (api("GET", "/status/central")["firewalls"] or [{"connected": False, "inSync": False}])[0]
        wait(lambda: branch_state()["inSync"], "the shared policy", 30)
        assert not reaches("office", "198.51.100.7") and reaches("office", "198.51.100.7", 8080), "the shared policy is not in force"
        assert reaches("lan", "203.0.113.1"), "it is in force on the server too"
        there = api("GET", "/central/firewalls/branch/api/config/running")
        assert there["central"]["name"] == "branch" and there["policies"][0]["name"] == "no-web", there["policies"]

        # The global setting replaced the one the branch had, and says so.
        assert there["dns"]["domain"] == "global.example", there["dns"]
        had = api("GET", "/status/central", run="run2")["overridden"]
        assert [o["path"] for o in had] == [["dns", "domain"]] and had[0]["own"][0].startswith("set dns domain "), had

        # One address plan for all. The server knows what the branch uses.
        def plan(c):
            c["subnets"] = [{"name": "sites", "prefix": "192.168.0.0/16"}, {"name": "branch-lan", "prefix": "192.168.50.0/24", "firewalls": ["branch"]}]
        commit(plan)
        wait(lambda: branch_state()["inSync"] and len(api("GET", "/config/running", run="run2").get("subnets") or []) == 2, "the address plan", 30)
        sites = api("GET", "/status/address-plan")
        uses = [(u.get("firewall"), u["address"]) for x in sites["subnets"] for u in x["uses"]]
        assert ("branch", "192.168.1.0/24") in uses and ("branch", "192.168.50.10") in uses, uses
        assert any("192.168.1.0/24" in w for w in sites["warnings"]), sites["warnings"]  # both use it
        new = api("POST", "/tools/free-address", {"subnet": "sites", "prefixLength": 24})["address"]
        assert new not in ("192.168.1.0/24", "192.168.20.0/24", "192.168.50.0/24"), new
        api("POST", "/tools/free-address", {"subnet": "sites", "prefixLength": 24}, want=(409,), run="run2")  # only the server gives these

        # Nothing depends on the server.
        fwd.kill()
        fwd.wait()
        branch.kill()
        branch.wait()
        sh("nft flush ruleset", "branch")
        branch = start_branch()
        assert not reaches("office", "198.51.100.7") and reaches("office", "198.51.100.7", 8080), "the branch needs the server"
        assert api("POST", "/tools/free-address", {"subnet": "branch-lan"}, run="run2")["address"].startswith("192.168.50."), "the branch can't plan its own addresses"
        d = api("GET", "/config/draft", run="run2")
        d["config"]["policies"].pop(0)
        api("PUT", "/config/draft", {"revision": d["revision"], "config": d["config"]}, want=(409,), run="run2")
        fwd = start(fast)
        wait(ready, "kvguardd", 60)
        wait(lambda: branch_state()["connected"], "the branch to come back", 60)
        commit(lambda c: c["central"]["shared"][0]["config"]["policies"][0].update(services=["ping"]))
        wait(lambda: reaches("office", "198.51.100.7") and not pings("office", "198.51.100.7"), "the new policy", 30)
    finally:
        branch.terminate()

        def undo(c):
            for k in ("central", "subnets", "allocations"):
                c.pop(k, None)
            c["zones"][0]["access"] = [a for a in c["zones"][0].get("access") or [] if a != "central"]
        commit(undo)
def t_bastion():
    "users sign in to the SSH bastion and reach only their servers, which are recorded"
    d = f"{tmp}/ssh"
    os.makedirs(d); os.makedirs("/run/sshd", exist_ok=True)
    os.chmod(d, 0o755)
    for k in ("host", "other", "ann", "bob"):
        sh(f"ssh-keygen -q -t ed25519 -N '' -f {d}/{k}")
    pub = lambda k: open(f"{d}/{k}.pub").read().strip()
    def server(key, *more):
        return spawn(["/usr/sbin/sshd", "-D", "-e", "-f", "/dev/null", "-p", "2200", "-h", f"{d}/{key}", *more, "-o", f"AuthorizedKeysFile={d}/authorized",
                      "-o", "UsePAM=yes", "-o", "StrictModes=no", "-o", "PidFile=none", "-o", "PermitRootLogin=yes", "-o", "Subsystem=sftp internal-sftp"], "lan", "sshd")
    host = server("host")
    def f(c):
        c["users"] += [{"name": "ann", "password": "correct horse battery", "sshKeys": [{"name": "laptop", "key": pub("ann")}]},
                       {"name": "bob", "sshKeys": [{"name": "laptop", "key": pub("bob")}]}]
        c["groups"].append({"name": "admins", "members": ["ann"]})
        c["bastion"] = {"enabled": True, "from": ["guest"]}
        c["sshServers"] = [{"name": "nas", "address": "192.168.1.10", "port": 2200, "login": "root", "users": ["admins"], "record": True, "description": "Storage"},
                           {"name": "jump", "address": "192.168.1.10", "port": 2200, "users": ["ann"], "tunnel": True},
                           {"name": "gone", "address": "192.168.1.10", "port": 2299, "users": ["bob"]},
                           {"name": "signed", "address": "192.168.1.10", "port": 2200, "login": "root", "users": ["ann"], "certificate": True, "approval": True}]
    commit(f)
    status = lambda: api("GET", "/status/bastion")
    open(f"{d}/authorized", "w").write(status()["publicKey"] + "\n" + pub("ann") + "\n")
    binary = os.path.join(os.path.dirname(args.kvguardd), "kvguard-bastion")
    os.makedirs(f"{tmp}/recordings")
    os.makedirs(f"{tmp}/root/var/lib", exist_ok=True)
    os.symlink(f"{tmp}/recordings", f"{tmp}/root/var/lib/kvguard-bastion")
    service = spawn([binary, "-listen", ":2222", "-socket", f"{tmp}/run/bastion.sock", "-recordings", f"{tmp}/recordings"], "fw", "bastion")
    wait(lambda: reaches("guest", "192.168.20.1", 2222, timeout=1), "the bastion", 30)
    assert not reaches("wan", "203.0.113.2", 2222, timeout=1), "open to a zone that is not named"
    opts = f"-F none -o StrictHostKeyChecking=no -o UserKnownHostsFile={d}/known -o IdentitiesOnly=yes"
    def ssh(who, cmd="", key=None, extra="", password=None, stdin=None):
        way = f"-o BatchMode=yes -i {d}/{key}" if key else "-o PubkeyAuthentication=no"
        before = f"sshpass -p '{password}' " if password else ""
        r = subprocess.run(f"ip netns exec guest {before}ssh {opts} {way} -p 2222 {extra} {who}@192.168.20.1 {cmd}", shell=True, capture_output=True, text=True, timeout=60, input=stdin)
        return r.returncode, r.stdout, r.stderr
    try:
        r = ssh("ann+nas", "'echo hi; echo bad >&2; exit 7'", "ann")
        assert r[:2] == (7, "hi\n") and "bad" in r[2], r
        r = ssh("ann+nas", "whoami", password="correct horse battery")
        assert r[:2] == (0, "root\n"), r
        assert ssh("ann+nas", "whoami", password="wrong")[0] != 0 and ssh("ann+nas", "whoami", "bob")[0] == 255
        r = ssh("bob+nas", "whoami", "bob")
        assert r[0] == 255 and "no server" in r[2], r
        r = ssh("bob+gone", "whoami", "bob")
        assert r[0] == 255 and "does not answer" in r[2], r
        # The list of servers, on a terminal.
        r = ssh("ann", "", "ann", "-tt", stdin="nas\recho $((40+2)) $TERM; exit\r")
        assert "Storage" in r[1] and "42" in r[1] and "gone" not in r[1], r
        # Files, in both ways and with old and new scp.
        open(f"{d}/file", "wb").write(os.urandom(3_000_000))
        for old in ("", "-O"):
            sh(f"scp {old} {opts} -i {d}/ann -P 2222 {d}/file ann+nas@192.168.20.1:{d}/copy", "guest")
            sh(f"scp {old} {opts} -i {d}/ann -P 2222 ann+nas@192.168.20.1:{d}/copy {d}/back", "guest")
            sh(f"cmp {d}/file {d}/back")
            os.remove(f"{d}/copy")
        # Passing through, with the user's own key on the server.
        jump = lambda name, port: sh(f"ssh {opts} -i {d}/ann -o ProxyCommand='ssh {opts} -i {d}/ann -p 2222 -W %h:%p ann@192.168.20.1' -p {port} root@{name} echo through", "guest", check=False)
        r = jump("jump", 22)
        assert r.stdout == "through\n", r.stderr
        assert jump("nas", 22).returncode == 255 and jump("192.168.1.10", 80).returncode == 255, "a tunnel that was not allowed"
        # Recordings.
        rec = api("GET", "/status/bastion/recordings")
        assert len(rec) >= 4 and {r["user"] for r in rec} == {"ann"} and all(r["server"] == "nas" for r in rec), rec
        screen = next(r for r in rec if not r.get("command"))
        text = open(f"{tmp}/recordings/{screen['id']}.cast").read()
        assert "42" in text and json.loads(text.splitlines()[0])["version"] == 2, text
        assert max(r["size"] for r in rec) < 5_000_000, rec
        # Ending a session, and losing access.
        def held():
            n = len(status()["sessions"])
            p = subprocess.Popen(f"ip netns exec guest ssh {opts} -i {d}/ann -tt -p 2222 ann+nas@192.168.20.1 sleep 300", shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            procs.append(p)
            wait(lambda: len(status()["sessions"]) == n + 1, "the session", 20)
            return p
        p = held()
        api("DELETE", f"/status/bastion/sessions/{status()['sessions'][0]['id']}")
        assert "administrator ended" in p.communicate(timeout=20)[0]
        wait(lambda: not status()["sessions"], "the end of the session")
        p = held()
        commit(lambda c: next(g for g in c["groups"] if g["name"] == "admins").update(members=[]))
        assert "no longer" in p.communicate(timeout=20)[0]
        commit(lambda c: next(g for g in c["groups"] if g["name"] == "admins").update(members=["ann"]))
        # Each file is in the log.
        said = open(f"{tmp}/bastion.log").read()
        assert all(re.search(rf'file transfer.*user=ann server=nas.*action={w} file={d}/copy ok=true', said) for w in ("upload", "download")), said[-3000:]
        # A session that is watched while it goes on.
        p = held()
        watcher = subprocess.Popen(["curl", "-sN", "--unix-socket", f"{tmp}/run/api.sock", f"http://x/api/v1/status/bastion/recordings/{status()['sessions'][0]['id']}?follow=true"], stdout=subprocess.PIPE, text=True)
        assert json.loads(watcher.stdout.readline())["version"] == 2
        assert watcher.poll() is None, "the recording does not go on"
        api("DELETE", f"/status/bastion/sessions/{status()['sessions'][0]['id']}")
        p.communicate(timeout=20)
        assert "administrator ended" not in watcher.communicate(timeout=20)[0]
        # A certificate instead of a key, after somebody approved it.
        open(f"{d}/ca", "w").write(status()["authority"] + "\n")
        host.terminate(); host.wait()
        host = server("host", "-o", f"TrustedUserCAKeys={d}/ca", "-o", "AuthorizedKeysFile=none")
        wait(lambda: reaches("fw", "192.168.1.10", 2200), "the server with certificates")
        def decide(body):
            p = subprocess.Popen(f"ip netns exec guest ssh {opts} -o BatchMode=yes -i {d}/ann -p 2222 ann+signed@192.168.20.1 whoami", shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            r = wait(lambda: status()["requests"], "the request", 20)[0]
            assert (r["user"], r["server"], r["command"]) == ("ann", "signed", "whoami"), r
            api("PUT", f"/status/bastion/requests/{r['id']}", body)
            out, err = p.communicate(timeout=30)
            return p.returncode, out, err
        r = decide({"approve": False})
        assert r[0] == 255 and "denied" in r[2], r
        r = decide({"approve": True, "minutes": 5})
        assert r[:2] == (0, "root\n") and "Waiting" in r[2], r
        assert ssh("ann+signed", "whoami", "ann")[1] == "root\n", "the time that was approved does not count"
        assert ssh("ann+nas", "whoami", "ann")[0] == 255, "the server takes the fixed key"
        # A server with another key than before.
        host.terminate(); host.wait()
        host = server("other")
        wait(lambda: reaches("fw", "192.168.1.10", 2200), "the other server")
        r = ssh("ann+nas", "whoami", "ann")
        assert r[0] == 255 and "another key" in r[2], r
        api("DELETE", "/status/bastion/host-keys/nas")
        assert ssh("ann+nas", "whoami", "ann")[1] == "root\n"
        done = [a["action"] for a in api("GET", "/audit")]
        assert "Sign in to the SSH bastion" in done and "Open an SSH session" in done and "End an SSH session" in done, done
    finally:
        service.terminate(); host.terminate()
        commit(lambda c: (c.pop("bastion"), c.pop("sshServers")))
    assert not os.path.exists(f"{tmp}/root/etc/kvguard/generated/bastion.env") and not reaches("guest", "192.168.20.1", 2222, timeout=1)


class Talk:
    """A connection that says something now and then."""
    def __init__(self, ns, addr, port, first=b""):
        self.p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-uc",
            f"import socket,sys\nc=socket.create_connection(('{addr}',{port}));c.settimeout(20)\nc.sendall({first!r});n=0\nwhile n<{len(first)}: n+=len(c.recv(99))\nfor l in sys.stdin:\n c.sendall(b'x')\n try: print(c.recv(1).decode())\n except Exception as e: print('dead',e)"],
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
    os.environ["KVGUARD_CLUSTER_SETTLE"] = "5s"
    dirs = ["-state", f"{tmp}/state-{m}", "-run", f"{tmp}/run-{m}", "-root", f"{tmp}/root-{m}"]
    d = spawn([args.kvguardd, *dirs, "-services=false", "-tunnels", f"-fast-path={'true' if fast else 'false'}", "-ports", "x0,x1,x2,c0"], m, "kvguardd-" + m)
    wait(lambda: ready("run-" + m), m, 60)
    return d, spawn([args.kvguardd, "-cluster", *dirs], m, "failover-" + m)


def like_networkd(m, iface):
    """Sets the lookup rules of an interface, which networkd does otherwise."""
    for rule in open(f"{tmp}/root-{m}/etc/systemd/network/10-kvguard-{iface}.network").read().split("[RoutingPolicyRule]")[1:]:
        r = dict(l.split("=", 1) for l in rule.split("[")[0].split() if "=" in l)
        sh(f"ip -4 rule add priority {r['Priority']} {'table ' + r['Table'] if 'Table' in r else r['Type']} protocol 78" + (f" fwmark {r['FirewallMark']}" if "FirewallMark" in r else "")
           + (f" oif {r['OutgoingInterface']}" if "OutgoingInterface" in r else "") + (f" suppress_prefixlength {r['SuppressPrefixLength']}" if "SuppressPrefixLength" in r else ""), m)


def echo_server(ns, port):
    spawn([sys.executable, "-c", "import socketserver\nclass H(socketserver.BaseRequestHandler):\n def handle(self):\n  while d:=self.request.recv(99): self.request.sendall(d)\n"
           f"class S(socketserver.ThreadingTCPServer):\n allow_reuse_address=True; daemon_threads=True\nS(('0.0.0.0',{port}),H).serve_forever()"], ns, "echo")
    wait(lambda: sh(f"ss -Hltn sport = :{port}", ns).stdout, f"port {port} at {ns}")


def cluster_sdwan(talk, power, both, everything):
    """The member that does the work also chooses the lines and has the tunnels to other sites."""
    before = api("GET", "/config/running", run="run-m2")
    key = {n: sh("wg genkey").stdout.strip() for n in ("here", "there")}
    public = {n: sh(f"echo {k} | wg pubkey").stdout.strip() for n, k in key.items()}
    sites = [{"name": "here", "publicKey": public["here"], "networks": ["192.168.60.0/24"], "direct": True, "lines": [{"number": "1", "address": "192.0.2.2"}]},
             {"name": "there", "publicKey": public["there"], "networks": ["10.9.0.0/24"], "direct": True, "lines": [{"number": "1", "address": "192.0.2.7"}]}]
    def f(c):
        c["zones"].append({"name": "sites", "interfaces": []})
        c["policies"].insert(0, {"name": "to-sites", "from": "inside", "to": "sites", "action": "allow"})
        c["policies"].insert(0, {"name": "from-sites", "from": "sites", "to": "inside", "action": "allow"})
        c["services"].append({"name": "second-way", "protocol": "tcp", "ports": ["7001"]})
        c["sdwan"] = {"name": "here", "privateKey": key["here"], "zone": "sites", "defaultLines": ["net", "switch"], "sites": sites, "acceleration": {"enabled": True},
                      "lines": [{"name": "net", "interface": "x0", "gateway": "192.0.2.1", "targets": ["192.0.2.1"], "number": 1},
                                {"name": "switch", "interface": "x0", "gateway": "192.0.2.9", "targets": ["192.0.2.9"]}]}
        c["policies"].insert(0, {"name": "steered", "from": "inside", "services": ["second-way"], "action": "continue", "wayOut": {"lines": ["switch"]}})
    # The other site is a single firewall. A line sends everything to its
    # gateway, so that one passes it on.
    sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0", "net")
    sh("ip link add far-x0 netns switch type veth peer name x0 netns far"); sh("ip link set far-x0 master br-x0 up", "switch")
    sh("ip link add x1 netns far type veth peer name eth0 netns far-in")
    for ns, dev, addr in (("far", "x0", "192.0.2.7/24"), ("far", "x1", "10.9.0.1/24"), ("far-in", "eth0", "10.9.0.10/24")):
        sh(f"ip addr add {addr} dev {dev}", ns); sh(f"ip link set {dev} up", ns)
    sh("ip route add default via 10.9.0.1", "far-in"); sh("ip route add default via 192.0.2.1", "far")
    sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.ip_early_demux=0 net.ipv4.tcp_fastopen=3 net.ipv4.tcp_autocorking=0", "far")
    sh("sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done'", "far")
    listen("far-in", 80, "listen-far")
    echo_server("far-in", 7000)
    far = spawn([args.kvguardd, "-state", f"{tmp}/state-far", "-run", f"{tmp}/run-far", "-root", f"{tmp}/root-far", "-services=false", "-tunnels", f"-fast-path={'true' if fast else 'false'}", "-ports", "x0,x1"], "far", "kvguardd-far")
    wait(lambda: ready("run-far"), "the other site", 60)
    def there(c):
        c["interfaces"] = [{"name": "x0", "type": "ethernet", "mode": "static", "addresses": ["192.0.2.7/24"]}, {"name": "x1", "type": "ethernet", "mode": "static", "addresses": ["10.9.0.1/24"]}]
        c["zones"] = [{"name": "outside", "interfaces": ["x0"]}, {"name": "inside", "interfaces": ["x1"], "access": ["https"]}, {"name": "sites", "interfaces": []}]
        c["routes"] = [{"destination": "0.0.0.0/0", "gateway": "192.0.2.1"}]
        c["dhcp"] = []; c["standards"] = []
        c["policies"] = [{"name": "from-sites", "from": "sites", "to": "inside", "action": "allow"}, {"name": "to-sites", "from": "inside", "to": "sites", "action": "allow"}]
        c["sdwan"] = {"name": "there", "privateKey": key["there"], "zone": "sites", "defaultLines": ["net"], "sites": sites, "acceleration": {"enabled": True},
                      "lines": [{"name": "net", "interface": "x0", "gateway": "192.0.2.1", "targets": ["192.0.2.1"], "number": 1}]}
    commit(there, "run-far")
    commit(f, "run-m2")
    for m in ("m1", "m2", "far"):
        wait(lambda: not sh("ip link show sdw0-1-1", m, check=False).returncode, "the tunnel between sites", 30)
        sh("ip link set sdw0-1-1 up", m)
        like_networkd(m, "x0"); like_networkd(m, "sdw0-1-1")
    # In a cluster, the failover service sets addresses and routes. Here nobody does.
    for i in ("x0", "sdw0-1-1"):
        sections = open(f"{tmp}/root-far/etc/systemd/network/10-kvguard-{i}.network").read().split("[")
        for l in "".join(sections).splitlines():
            if l.startswith("Address="):
                sh(f"ip addr replace {l[8:]} dev {i} nodad", "far")
        for r in (dict(l.split("=", 1) for l in x.splitlines() if "=" in l) for x in sections if x.startswith("Route]")):
            sh(f"ip {'-6' if ':' in r['Destination'] else '-4'} route replace {r['Destination']} dev {i} table {r.get('Table', 'main')}" + (f" via {r['Gateway']}" if "Gateway" in r else ""), "far")
    state = lambda m: api("GET", "/status/sdwan", run="run-" + m)
    up = lambda m: [l["measure"]["state"] for l in state(m)["lines"]] == ["up", "up"] and [t["measure"]["state"] for t in state(m)["tunnels"]] == ["up"]
    works = lambda: seen_as("far-in", "192.168.60.10", 80) == "10.9.0.10" and seen_as("pc1", "10.9.0.10", 80) == "192.168.60.10" and reaches("pc1", "198.51.100.7", 7001)
    # What a member without work sends itself has to go through the other one.
    online = lambda m: reaches(m, "198.51.100.7", 80)
    wait(lambda: up("m2") and state("far")["tunnels"][0]["measure"]["state"] == "up", "the lines and the tunnel", 30)
    wait(works, "traffic to the other site", 20)
    assert state("m1")["lines"] == [] and not sh("ip route show table 19999", "m1", check=False).stdout, "the reserve chooses lines"
    assert online("m2") and online("m1"), "a member cannot reach the internet"
    # Only the member that does the work accelerates.
    proxies = {}
    def accelerate(m):
        os.makedirs(f"{tmp}/root-{m}/run/kvguard-accelerate", exist_ok=True)
        proxies[m] = spawn([f"{bins}/kvguard-accelerate", "-config", f"{tmp}/root-{m}/etc/kvguard/generated/accelerate.json", "-socket", f"{tmp}/root-{m}/run/kvguard-accelerate/control.sock"], m, f"accelerate-{m}")
    fast_way = lambda m: api("GET", "/status/acceleration", run="run-" + m)
    def accelerated(m):
        wait(lambda: all(s["ready"] for x in (m, "far") for s in fast_way(x)["sites"]) and "sdw0" in sh("nft list chain inet kvguard accelerated_sites", m).stdout, "the proxies to find each other", 30)
        before = fast_way(m)["total"]
        assert works()
        wait(lambda: fast_way(m)["total"] > before, "a connection to be accelerated")
    accelerate("far"); accelerate("m2")
    accelerated("m2")
    assert fast_way("m1")["reserve"] and not fast_way("m1")["running"] and not fast_way("m2").get("reserve"), fast_way("m1")
    lost = Talk("pc1", "10.9.0.10", 7000)
    way = Talk("pc1", "198.51.100.7", 7001)
    time.sleep(1)
    power("m2", False)
    gap = way.check()
    assert gap < 7, gap
    accelerate("m1")  # the service manager does this on a real one
    wait(lambda: up("m1") and works(), "the lines and the tunnel on the first member", 60)
    accelerated("m1")
    began = time.time()
    try:
        lost.check()
        raise RuntimeError("an accelerated connection cannot have moved")
    except (AssertionError, BrokenPipeError) as e:
        print(f"     an accelerated connection ended {time.time() - began:.1f} s after its next word: {e}", flush=True)
    assert online("m1")
    power("m2", True)
    wait(both([*everything, "sdw0-1-1"], []), "the first member to keep the work", 30)
    wait(lambda: state("m2")["lines"] == [] and not sh("ip route show table 19999", "m2", check=False).stdout, "the second member to leave the lines alone", 30)
    proxies["m2"].terminate()
    assert fast_way("m2")["reserve"] and not fast_way("m1").get("reserve")
    wait(lambda: online("m2"), "the reserve to reach the internet", 15)
    way.check()
    # The rest of the test starts with the second member at work.
    api("PUT", "/cluster/members/m1/standby", {"standby": True}, run="run-m1")
    wait(both([], [*everything, "sdw0-1-1"]), "the first member to hand over", 20)
    way.check(); talk.check()
    api("PUT", "/cluster/members/m1/standby", {"standby": False}, run="run-m1")
    wait(works, "traffic to the other site after handing over", 40)
    for p in (*proxies.values(), far):
        p.terminate(); p.wait()
    def g(c):
        for k in ("zones", "services", "policies"):
            c[k] = before[k]
        c.pop("sdwan")
    commit(g, "run-m2")
    for m in ("m1", "m2"):
        wait(lambda: sh("ip link show sdw0-1-1", m, check=False).returncode, "the end of the tunnel between sites")
        sh("ip rule flush protocol 78", m)


def shared(m, own=False):
    """The connections of the other member that conntrackd has here, or its own."""
    return sh(f"conntrackd -C {tmp}/run-{m}/conntrackd.conf {'-i' if own else '-e'}", m, check=False).stdout


def cluster_features(talk, power, both, everything, ps):
    """What the second member does now goes to the first one."""
    before = api("GET", "/config/running", run="run-m2")
    private, public = {}, {}
    for n in ("m", "net"):
        private[n] = sh("wg genkey").stdout.strip()
        public[n] = sh(f"echo {private[n]} | wg pubkey").stdout.strip()
    def f(c):
        add_tunnel(c, {"name": "wg0", "type": "wireguard", "mode": "static", "addresses": ["10.8.0.1/24"], "wireguard": {
            "privateKey": private["m"], "listenPort": 51821, "peers": [{"name": "net", "publicKey": public["net"], "networks": ["10.8.0.2/32"]}]}})
        c["services"] += [{"name": "second-way", "protocol": "tcp", "ports": ["7001"]}, {"name": "any-app", "protocol": "tcp", "ports": ["7002"]}]
        out = {"from": "inside", "to": "outside", "services": ["any-app"]}
        c["policies"][:0] = [out | {"name": "ssh-only", "apps": ["ssh"], "action": "allow"}, out | {"name": "no-other-app", "action": "deny"},
                             {"name": "vpn-web", "from": "vpn", "to": "inside", "services": ["http"], "action": "allow"}]
        c["policies"].insert(0, {"name": "another-way", "from": "inside", "services": ["second-way"], "action": "continue", "wayOut": {"gateway": "192.0.2.9"}})
    commit(f, "run-m2")
    for m in ("m1", "m2"):
        wait(lambda: os.path.exists(f"{tmp}/root-{m}/etc/kvguard/generated/apps.json") and not sh("ip link show wg0", m, check=False).returncode, "the new configuration")
        sh("ip link set wg0 up", m)  # what networkd does, also with the lookup rules
        like_networkd(m, "x0")
        ps.append(spawn([f"{bins}/kvguard-apps", "-apps", f"{tmp}/root-{m}/etc/kvguard/generated/apps.json"], m, f"apps-{m}"))
        wait(lambda: len(sh("cat /proc/net/netfilter/nfnetlink_queue", m, check=False).stdout.splitlines()) == 3, "the classifier")
    sh("ip link add wgn type wireguard", "net"); sh("ip addr add 10.8.0.2/24 dev wgn", "net")
    sh(f"echo {private['net']} >{tmp}/wgn.key; ip netns exec net wg set wgn private-key {tmp}/wgn.key peer {public['m']} endpoint 192.0.2.2:51821 allowed-ips 10.8.0.0/24,192.168.60.0/24")
    sh("ip link set wgn up", "net"); sh("ip route add 192.168.60.0/24 dev wgn", "net")
    peers = lambda: [bool(sh("wg show wg0 peers", m).stdout.strip()) for m in ("m1", "m2")]
    wait(lambda: seen_as("net", "192.168.60.10", 80) == "10.8.0.2", "the tunnel", 20)
    assert peers() == [False, True], peers()
    hello = b"SSH-2.0-test\r\n"
    way = Talk("pc1", "198.51.100.7", 7001)
    ssh = Talk("pc1", "198.51.100.7", 7002, hello)
    assert not reaches("pc1", "192.0.2.1", 7001), "the second way is not another one"
    def other_app():
        try:
            Talk("pc1", "198.51.100.7", 7002, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        except (AssertionError, BrokenPipeError):
            return True
    time.sleep(1)
    power("m2", False)
    for what, t in (("a connection with a policy route", way), ("a connection allowed for its app", ssh), ("an older one", talk)):
        try:
            gap = t.check()
        except AssertionError as e:
            for m in ("m1", "m2"):
                print(f"---- connections at {m}\n" + sh("cat /proc/net/nf_conntrack", m, check=False).stdout + "own:\n" + shared(m, True) + "of the other:\n" + shared(m), flush=True)
            raise AssertionError(f"{what}: {e}") from e
        assert gap < 7, (what, gap)
    assert reaches("pc1", "198.51.100.7", 7001), "the policy route does not work on the first member"
    t = time.time()
    wait(lambda: seen_as("net", "192.168.60.10", 80) == "10.8.0.2", "the tunnel on the first member", 40)
    print(f"     the tunnel was back {time.time() - t:.0f} s after the connections", flush=True)
    Talk("pc1", "198.51.100.7", 7002, hello)
    assert other_app(), "another app got through"
    power("m2", True)
    wait(lambda: peers() == [True, False], "the second member to leave the tunnel alone", 30)
    way.check(); ssh.check()
    def g(c):
        for k in ("interfaces", "zones", "services", "policies"):
            c[k] = before[k]
    wait(both([*everything, "wg0"], []), "the first member to keep the work")
    commit(g, "run-m1")
    wait(lambda: sh("ip link show wg0", "m2", check=False).returncode, "the end of the tunnel on both")


def cluster_central(both, everything, ps):
    """The cluster is one firewall for a central server."""
    sh("ip link add net-hub netns switch type veth peer name h0 netns hub"); sh("ip link set net-hub master br-x0 up", "switch")
    sh("ip link add h1 type dummy", "hub"); sh("ip addr add 192.0.2.20/24 dev h0", "hub"); sh("ip link set h0 up", "hub")
    ps.append(spawn([args.kvguardd, "-state", f"{tmp}/state-hub", "-run", f"{tmp}/run-hub", "-root", f"{tmp}/root-hub", "-services=false", "-fast-path=false", "-ports", "h0,h1"], "hub", "kvguardd-hub"))
    wait(lambda: ready("run-hub"), "the server", 60)
    def f(c):
        named(c["interfaces"], "h0").update(mode="static", addresses=["192.0.2.20/24"])
        c["zones"][0].update(access=["central"])
        c["central"] = {"role": "server", "addresses": ["192.0.2.20"], "shared": [{"name": "all", "all": True, "config": {
            "policies": [{"name": "shared", "from": "inside", "to": "outside", "services": ["ping"], "action": "deny"}]}}]}
    commit(f, "run-hub")
    api("POST", "/central/join", {"code": api("POST", "/central/invitations", {"name": "cluster"}, run="run-hub")["code"]}, run="run-m1")
    has = lambda service: all(any(p["name"] == "shared" and p["services"] == [service] for p in api("GET", "/config/running", run="run-" + m)["policies"]) for m in ("m1", "m2"))
    versions = lambda: [len(api("GET", "/config/history", run="run-" + m)) for m in ("m1", "m2")]
    def share(service):
        n = versions()
        commit(lambda c: c["central"]["shared"][0]["config"]["policies"][0].update(services=[service]), "run-hub")
        wait(lambda: has(service), "the shared change on both", 30)
        time.sleep(4)
        assert has(service) and versions() == [x + 1 for x in n], (n, versions())
    wait(lambda: has("ping"), "the shared policy on both", 30)
    time.sleep(4)
    share("dns")
    api("PUT", "/cluster/members/m1/standby", {"standby": True}, run="run-m2")
    wait(both([], everything), "the first member to hand over")
    share("ping")
    api("PUT", "/cluster/members/m1/standby", {"standby": False}, run="run-m2")
    wait(both(["x0", "x1"], ["x2"]), "the first member to work again", 20)
    api("POST", "/central/leave", run="run-m1")
    wait(lambda: not api("GET", "/config/running", run="run-m2").get("central", {}).get("role") == "client", "both to leave the server")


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
        sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.ip_early_demux=0 net.ipv4.tcp_fastopen=3 net.ipv4.tcp_autocorking=0", m)
        # Packets from the other member come through the cable, as in packaging/files/sysctl.conf.
        sh("sh -c 'for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done'", m)
    for port in (80, 8080):
        listen("net", port, f"listen-net-{port}")
    listen("pc1", 80, "listen-pc1")
    # The switch itself is a second way to the internet. Port 7001 is only there.
    sh("ip addr add 192.0.2.9/24 dev br-x0", "switch"); sh("ip addr add 198.51.100.7/32 dev lo", "switch"); sh("ip link set lo up", "switch")
    for ns, port in [("net", 7000), ("switch", 7001), ("net", 7002)]:
        echo_server(ns, port)
    ps = [*start_member("m1"), *start_member("m2")]
    status = lambda m: api("GET", "/status/cluster", run="run-" + m)
    work = lambda m: next(x["active"] for x in status(m)["members"] if x["name"] == m)
    has = lambda m, a: f" {a}/" in sh("ip -4 addr show", m).stdout
    def both(a, b):  # what each member serves
        return lambda: work("m1") == a and work("m2") == b and [has(m, "192.168.61.1") for m in ("m1", "m2")] == ["x2" in a, "x2" in b]
    synced = lambda: all(len(status(m)["members"]) == 2 and all(x["online"] and x["inSync"] for x in status(m)["members"]) for m in ("m1", "m2"))
    def power(m, on):
        # All at once, as a power failure does.
        sh("printf '%s\\n' " + " ".join(f"'link set {m}-{port} {'up' if on else 'down'}'" for port in ("x0", "x1", "x2", "c0")) + " | ip netns exec switch ip -batch -")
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
            c["standards"] = [{"name": "internet", "to": "outside", "sender": {"use": "outgoing"}}]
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
        assert "serves x0" not in open(f"{tmp}/kvguardd-m2.log").read(), "both worked for a moment"
        assert reaches("pc1", "192.168.60.1", 4443), "the firewall cannot be managed"
        assert not reaches("pc1", "192.168.60.1", 8445), "the port for members is open to all"

        code = api("POST", "/status/guests/vouchers", {}, run="run-m1")[0]["code"]
        wait(lambda: [v["code"] for v in api("GET", "/status/guests/vouchers", run="run-m2")] == [code], "the voucher on the other member")
        api("DELETE", "/status/guests/vouchers/" + code, run="run-m2")
        wait(lambda: api("GET", "/status/guests/vouchers", run="run-m1") == [], "the voucher to go on both")

        # A policy forbids new connections, so only a known one goes on.
        talk = Talk("pc1", "198.51.100.7", 7000)
        # Both can lose the service that shares connections at the same time.
        # The one in reserve has to get the open ones again.
        wait(lambda: "dport=7000" in shared("m2"), "the connection to be shared", 30)
        sh("pkill -9 -f 'conntrackd -C .*/run-m[12]/'")
        wait(lambda: not shared("m2"), "the end of the service", 5)
        wait(lambda: "dport=7000" in shared("m2"), "the connection to be shared again", 30)
        commit(lambda c: c["policies"].insert(0, {"name": "no-echo", "from": "inside", "to": "outside", "services": ["echo"], "action": "deny"}), "run-m2")
        wait(lambda: api("GET", "/config/running", run="run-m1")["policies"][0]["name"] == "no-echo", "the change to reach the other member")
        assert not reaches("pc1", "198.51.100.7", 7000)
        talk.check()
        time.sleep(1)

        for m in ("m1", "m2"):
            assert open(f"{tmp}/failover-{m}.log").read().count("the other member is there") == 1, "the members lost each other during a change"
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
        assert gap < 7, gap
        wait(lambda: work("m2") == everything, "all of the work to move")
        assert seen_as("pc1", "198.51.100.7", 80) == "192.0.2.2" and not reaches("pc1", "198.51.100.7", 7000)
        commit(lambda c: c["system"].update(hostname="changed-apart"), "run-m2")
        power("m1", True)
        wait(synced, "the first member to come back", 30)
        wait(both([], everything), "the first member to stay in reserve")
        time.sleep(6)
        assert both([], everything)() and api("GET", "/config/running", run="run-m1")["system"]["hostname"] == "changed-apart"
        talk.check()

        cluster_sdwan(talk, power, both, everything)
        cluster_features(talk, power, both, everything, ps)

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
        assert gap < 7, gap
        wait(lambda: work("m1") == everything, "all of the work to move")
        # Where work moves between members that both go on, policies decide again.
        commit(lambda c: c["policies"][2].update(services=["http", "echo"]), "run-m1")
        # Cut off, the second member took all addresses. The network can hear that
        # in the moment before the two hear each other again.
        wait(lambda: has("m2", "192.0.2.2"), "the second member to go on alone")
        power("m2", True)
        sh(f"{sys.executable} -c \"" + "import socket;s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW);s.bind(('x0',0x806));m=s.getsockname()[4];a=socket.inet_aton('192.0.2.2');"
           "s.send(b'\\xff'*6+m+bytes.fromhex('0806000108000604'+'0002')+m+a+m+a)\"", "m2")
        wait(both(["x0", "x1"], ["x2"]), "the second member to take its work back", 30)
        gap = across.check()
        assert gap < 3, f"the connection went on only after {gap:.1f} s"
        api("PUT", "/cluster/members/m1/standby", {"standby": True}, run="run-m2")
        wait(both([], everything), "the first member to hand over")
        assert talk.check() < 1.5 and across.check() < 1.5
        api("PUT", "/cluster/members/m1/standby", {"standby": False}, run="run-m2")
        wait(both(["x0", "x1"], ["x2"]), "the first member to work again", 20)
        assert talk.check() < 1.5 and across.check() < 1.5

        cluster_central(both, everything, ps)
        api("DELETE", "/cluster/members/m2", run="run-m1")
        wait(lambda: work("m1") == everything and status("m2").get("removed") and not has("m2", "192.168.61.1"), "the second member to go", 20)
        assert reaches("pc2", "198.51.100.7") and talk.check() < 1.5
        api("POST", "/cluster/leave", run="run-m1")
        assert status("m1")["members"] == []
    except Exception:
        # What each member knows about the connections, before all of it is gone.
        for m, cmds in {"m1": ("conntrack -L -p tcp -o extended,id", "ip -4 route", "ip neigh", "ip -br addr", "nft list chain inet kvguard forward"),
                        "m2": ("conntrack -L -p tcp -o extended,id", "ip -4 route", "ip neigh", "ip -br addr", "nft list chain inet kvguard forward"),
                        "pc2": ("ip neigh", "ss -tnoi"), "net": ("ip neigh", "ss -tnoi")}.items():
            for c in cmds:
                print(f"--- {m}: {c}\n{sh(c, m, check=False).stdout[-3500:]}", flush=True)
        raise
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
    assert not reaches("lan", "192.168.1.1", 4443)
    wait(lambda: reaches("lan", "192.168.1.1", 4443, timeout=1), "the way back", 75)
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


def t_assistant():
    "a fix from the assistant survives a restart and changes traffic only after somebody applies it"
    global fwd
    topics = ["policies", "routes", "neighbors", "connections", "modules", "containers", "ips", "antivirus", "decryption", "telemetry", "central", "events", "dynamic-dns"]
    turns = [
        [("show_configuration", {"path": "policy"}), ("read_logs", {"source": "system", "contains": "kvguardd"}), ("read_logs", {"source": "traffic", "contains": "guest-web"}),
         *[("show_status", {"topic": t}) for t in topics],
         ("propose_fix", {"title": "Take over", "reason": "A log line said so", "commands": ["set user mallory role admin password long-enough-password"]}),
         ("propose_fix", {"title": "Allow port 8080 for guests", "reason": "You asked for it", "commands": [
             "set service alt protocol tcp port 8080", "set policy guest-alt from guest to outside service alt action allow"]})],
        "Apply the proposal if you agree.",
    ]
    asked = []

    class Service(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            asked.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
            turn = turns.pop(0)
            message = {"role": "assistant", "content": turn} if isinstance(turn, str) else {"role": "assistant", "content": None, "tool_calls": [
                {"id": f"t{i}", "type": "function", "function": {"name": n, "arguments": json.dumps(v)}} for i, (n, v) in enumerate(turn)]}
            body = json.dumps({"id": "m", "object": "chat.completion", "choices": [{"index": 0, "message": message, "finish_reason": "stop" if isinstance(turn, str) else "tool_calls"}],
                               "usage": {"prompt_tokens": 9, "completion_tokens": 9}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a): pass

    # The service runs in this process, with its socket on the firewall.
    here, there = os.open("/proc/self/ns/net", os.O_RDONLY), os.open("/run/netns/fw", os.O_RDONLY)
    os.setns(there, os.CLONE_NEWNET)
    try:
        web = http.server.ThreadingHTTPServer(("127.0.0.1", 8098), Service)
    finally:
        os.setns(here, os.CLONE_NEWNET)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        assert api("POST", "/assistant/conversations", {"text": "hi"}, want=(409,)), "it answers while it is off"
        commit(lambda c: c.update(assistant={"enabled": True, "apiKey": "key-of-the-service", "url": "http://127.0.0.1:8098/v1", "model": "test"}))
        version = api("GET", "/status")["version"]["version"]
        assert reaches("guest", "203.0.113.1", 80)
        wait(lambda: api("GET", "/events?search=guest-web"), "the decision in the log")
        id = api("POST", "/assistant/conversations", {"text": "Guests need port 8080", "screen": {"page": "/zones", "title": "Zones", "text": "guest"}})["info"]["id"]
        talk = wait(lambda: (lambda x: not x["info"]["busy"] and x)(api("GET", f"/assistant/conversations/{id}")), "the answer", 40)
        fixes = [e for e in talk["entries"] if e["kind"] == "proposal"]
        assert [e["text"] for e in fixes] == ["Allow port 8080 for guests"] and talk["entries"][-1]["kind"] == "answer", talk
        assert "destinationPort" in asked[1], "the decision is missing: " + asked[1]
        failed = [m["content"] for m in json.loads(asked[1])["messages"] if m["role"] == "tool" and m["content"].startswith("Error: ")]
        assert len(failed) == 1 and "user" in str(failed), failed  # only the hostile proposal
        assert "/zones" in asked[0] and "guest-web" in asked[1] and "key-of-the-service" not in "".join(asked)
        assert api("GET", "/status")["version"]["version"] == version and not reaches("guest", "203.0.113.1", 8080)
        # An update restarts the service, and the open fix is still there.
        fwd.terminate(); fwd.wait()
        fwd = start(fast)
        wait(ready, "kvguardd", 60)
        kept = api("GET", f"/assistant/conversations/{id}")
        assert [e["text"] for e in kept["entries"]] == [e["text"] for e in talk["entries"]] and kept["info"]["proposals"] == 1, kept
        file = f"{tmp}/state/assistant/{id}.json"
        assert os.stat(file).st_mode & 0o777 == 0o600 and "key-of-the-service" not in open(file).read()
        api("POST", f"/assistant/conversations/{id}/proposals/1/apply", {"confirmMinutes": 1})
        assert reaches("guest", "203.0.113.1", 8080)
        api("DELETE", "/config/confirm")
        assert not reaches("guest", "203.0.113.1", 8080), "the fix stayed without a confirmation"
    finally:
        web.shutdown()
        web.server_close()
        os.close(here); os.close(there)
        commit(lambda c: c.pop("assistant", None))
    assert not os.listdir(f"{tmp}/state/assistant"), "conversations stay while it is off"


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
    assert not reaches("road", "192.168.1.1", 4443), "the firewall itself"
    assert not reaches("lan", "10.8.0.2"), "the way back needs its own policy"
    p = vpn_peer("wg0", "phone")
    assert p["connected"] and p["rxBytes"] and p["endpoint"].startswith("198.51.100.66:"), p
    # Another peer must not disturb this one.
    key = sh("wg genkey | wg pubkey").stdout.strip()
    commit(lambda c: named(c["interfaces"], "wg0")["wireguard"]["peers"].append({"name": "other", "publicKey": key, "networks": ["10.8.0.9/32"]}))
    assert vpn_peer("wg0", "phone")["since"] == p["since"] and reaches("road", "192.168.1.10")
    saved = open(f"{tmp}/state/ngfw.conf").read()
    assert "private-key sealed:" in saved and "preshared-key sealed:" in saved, saved
    phone = lambda **kw: commit(lambda c: named(named(c["interfaces"], "wg0")["wireguard"]["peers"], "phone").update(kw))
    phone(disabled=True)
    assert not reaches("road", "192.168.1.10"), "a disabled peer"
    phone(disabled=False, expires=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 25)))
    wait(lambda: reaches("road", "192.168.1.10"), "a peer whose time is not over", 20)
    wait(lambda: not reaches("road", "192.168.1.10"), "the end of its time", 40)
    sh(f"wg-quick down {conf}", "road")
    commit(lambda c: drop_tunnel(c, "wg0"))
    assert sh("ip link show wg0", "fw", check=False).returncode, "the interface is still there"


def t_phones():
    "a phone joins with one step, and a guest reaches only the internet until the end"
    setup_road()
    keep = json.loads(json.dumps(api("GET", "/config/running")))
    edit(lambda c: c["system"].update(hostname="not-yet"))  # somebody else is in the middle of something
    now = api("GET", "/vpn/phones")
    assert not now["ready"] and now["address"] == "203.0.113.2" and now["zone"] == "inside", now

    def join(name, tunnel, **kw):
        client = api("POST", "/vpn/phones", {"name": name, **kw})
        own, six = named(api("GET", "/config/running")["interfaces"], tunnel)["addresses"]
        sh(f"ip addr replace {own} dev {tunnel}", "fw"); sh(f"ip addr replace {six} dev {tunnel}", "fw"); sh(f"ip link set {tunnel} up", "fw")  # what networkd does
        conf = f"{tmp}/{name}.conf"
        assert f"DNS = {own[:-3]}, {six[:-3]}\n" in client["config"], client
        open(conf, "w").write("".join(l for l in client["config"].splitlines(True) if not l.startswith("DNS")))
        sh(f"wg-quick up {conf}", "road")
        return conf, client["address"].split("/")[0], own[:-3], client["address"].split(", ")[1].split("/")[0]
    try:
        conf, addr, gateway, six = join("anna-phone", "phones")
        wait(lambda: reaches("road", "192.168.1.10"), "the phone at home", 20)
        assert seen_as("road", "192.168.1.10", 80) == addr
        assert seen_as("road", "203.0.113.1", 80) == "203.0.113.2", "the internet through the tunnel"
        assert seen_as("road", "2001:db8:2::10", 80) == six, "home with IPv6"
        assert seen_as("road", "2001:db8:1::1", 80) == "2001:db8:1::2", "the internet with IPv6"
        # No DNS service runs in this test. Refused means the rules let the question through.
        assert "refused" in sh(f"dig +time=2 +tries=1 @{gateway} nas.home.arpa", "road", check=False).stdout, "names at home"
        assert not reaches("road", "192.168.1.1", 4443), "the web interface"
        d = api("GET", "/config/draft")
        assert [c["path"][0] for c in d["changes"]] == ["system"] and api("GET", "/config/running")["system"]["hostname"] != "not-yet", d["changes"]
        sh(f"wg-quick down {conf}", "road")
        end = time.time() + 45
        conf, *_ = join("visitor", "vpn-guests", reach="internet", expires=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(end)))
        wait(lambda: reaches("road", "203.0.113.1"), "the internet for the guest", 20)
        assert reaches("road", "2001:db8:1::1"), "the internet for the guest with IPv6"
        assert not reaches("road", "192.168.1.10") and not reaches("road", "2001:db8:2::10"), "a guest inside"
        wait(lambda: not reaches("road", "203.0.113.1"), "the end of the visit", 70)
        assert time.time() >= end - 1, "too early"
    finally:
        for n in ("anna-phone", "visitor"):
            sh(f"wg-quick down {tmp}/{n}.conf", "road", check=False)
        commit(lambda c: (c.clear(), c.update(keep)))
    assert sh("ip link show phones", "fw", check=False).returncode, "the tunnel is still there"


def charon(ns, directory):
    """Starts strongSwan with its settings in directory."""
    os.makedirs(f"{directory}/run", exist_ok=True)
    os.makedirs(f"{directory}/etc/swanctl/conf.d", exist_ok=True)
    open(f"{directory}/etc/swanctl/swanctl.conf", "w").write("include conf.d/*.conf\n")
    open(f"{directory}/strongswan.conf", "w").write(
        "charon-systemd {\n filelog { stdout { flush_line = yes } }\n load_modular = yes\n install_routes = %s\n plugins {\n  include /etc/strongswan.d/charon/*.conf\n  vici { socket = unix://%s/run/charon.vici }\n }\n}\n"
        % ("no" if ns == "fw" else "yes", directory))
    p = spawn(["env", f"STRONGSWAN_CONF={directory}/strongswan.conf", "/usr/sbin/charon-systemd"], ns, f"charon-{ns}")
    wait(lambda: os.path.exists(f"{directory}/run/charon.vici"), "strongSwan", 30)
    return p


def swanctl(ns, directory, *what):
    r = sh(f"env SWANCTL_DIR={directory}/etc/swanctl swanctl {' '.join(what)} --uri unix://{directory}/run/charon.vici", ns, check=False)
    return r.returncode == 0, r.stdout + r.stderr


def xfrm_interface(name):
    number = next(l for l in open(f"{tmp}/root/etc/systemd/network/10-kvguard-{name}.netdev") if l.startswith("InterfaceId=")).split("=")[1].strip()
    sh(f"ip link add {name} type xfrm if_id {number}", "fw"); sh(f"ip link set {name} mtu 1400 up", "fw")


def t_quarantine():
    "a device that attacks others is cut off, also in open connections, until somebody releases it"
    before = api("GET", "/config/running")
    names = None
    echo()
    mac = sh("cat /sys/class/net/trunk/address", "lan").stdout.strip()
    def talk():
        p = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-c",
            "import socket,time\ns=socket.create_connection(('203.0.113.1',5001),5)\ns.settimeout(4)\nfor n in range(10**6):\n s.sendall(b'x'); assert s.recv(1); n==20 and print('open',flush=True); time.sleep(.02)"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        assert p.stdout.readline() == "open\n"
        return p
    def attack(source, severity="Major"):
        "what an engine of intrusion prevention writes when it finds an attack"
        s = socket.socket(socket.AF_UNIX)
        s.connect(f"{tmp}/root/run/kvguard/ips/block.events")
        s.sendall(json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime()), "event_type": "alert", "src_ip": source, "src_port": 40000, "dest_ip": "203.0.113.1", "dest_port": 80, "proto": "TCP",
            "alert": {"action": "blocked", "signature_id": 9000009, "signature": "TEST worm", "severity": 1, "metadata": {"signature_severity": [severity]}}}).encode() + b"\n")
        s.close()
    held = lambda: api("GET", "/status/quarantine")["devices"]
    alerts = lambda: [e["event"] for e in api("GET", "/status/alerts")]
    def f(c):
        c["policies"][:0] = [{"name": "all-out", "from": "inside", "to": "outside", "action": "allow"}]
        c["addresses"].append({"name": "updates", "type": "static", "values": ["198.51.100.8"]})
        c["quarantine"] = {"enabled": True, "zones": ["inside"], "allow": ["updates"], "rules": [{"name": "attacks", "triggers": ["attack"], "action": "isolate"}]}
    commit(f)
    try:
        open_ = talk()
        assert reaches("lan", "203.0.113.1", 80) and reaches("lan", "198.51.100.7", 80) and pings("lan", "192.168.1.1")
        attack("192.168.1.10", "Minor")
        attack("192.168.1.10")
        wait(held, "the quarantine")
        d = held()[0]
        assert d["id"] == mac and "192.168.1.10" in d["addresses"] and "TEST worm" in d["text"], d
        assert open_.wait(15) != 0, "an open connection went on"
        assert not reaches("lan", "203.0.113.1", 80) and not pings("lan", "203.0.113.1") and not pings("lan", "192.168.1.1")
        assert reaches("lan", "198.51.100.8", 80), "what stays reachable"
        assert reaches("lan", "192.168.1.1", 4443), "nobody could undo a mistake"
        assert {"attack", "quarantine"} <= set(alerts()), alerts()
        why = api("POST", "/tools/policy-test", {"source": "192.168.1.10", "destination": "203.0.113.1", "protocol": "tcp", "port": 80})
        assert why["action"] == "deny" and "quarantine" in why["reason"], why
        # A commit loads new rules. They begin with the device.
        commit(lambda c: c["quarantine"].update(minutes=30))
        assert not reaches("lan", "203.0.113.1", 80)
        api("DELETE", f"/status/quarantine/{mac}")
        assert held() == [] and reaches("lan", "203.0.113.1", 80)
        attack("192.168.1.10"); time.sleep(1)
        assert held() == [], "back at once after a release"
        # By hand it can go back.
        assert api("POST", "/status/quarantine", {"address": "192.168.1.10", "text": "Looks odd"})["reason"] == "manual"
        assert not reaches("lan", "203.0.113.1", 80)
        api("POST", "/status/quarantine", {"address": "203.0.113.1"}, want=(422,))
        commit(lambda c: c["quarantine"].update(overrides=[{"name": "lan-host", "devices": ["192.168.1.10"], "action": "exempt", "reason": "test"}]))
        wait(lambda: reaches("lan", "203.0.113.1", 80), "the override", 10)
        o = api("GET", "/config/running")["quarantine"]["overrides"][0]
        assert o["by"] and o["added"], o

        # Restricted, it still has the internet and names, and nothing inside.
        commit(lambda c: c["quarantine"].update(overrides=[], notice=True, noticeText="Call IT") or c["policies"].insert(0, {"name": "to-guest", "from": "inside", "to": "guest", "action": "allow"}))
        for h in held(): api("DELETE", f"/status/quarantine/{h['id']}")
        names = dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq")
        name = lambda: sh("dig +short +time=2 +tries=1 @192.168.1.1 nas.home.arpa", "lan", check=False)
        wait(lambda: name().stdout.strip() == "192.168.1.10", "a DNS answer")
        assert pings("lan", "192.168.20.10"), "no way to the guests"
        api("POST", "/status/quarantine", {"address": "192.168.1.10", "action": "restrict"})
        assert reaches("lan", "203.0.113.1", 80) and pings("lan", "203.0.113.1") and not pings("lan", "192.168.20.10"), "restricted"
        assert name().stdout.strip() == "192.168.1.10", "no DNS for a restricted device"
        why = lambda to: api("POST", "/tools/policy-test", {"source": "192.168.1.10", "destination": to, "protocol": "tcp", "port": 80})["action"]
        assert why("203.0.113.1") == "allow" and why("192.168.20.10") == "deny"

        # Isolated, its user sees why there is no internet.
        d = api("PATCH", f"/status/quarantine/{mac}", {"action": "isolate", "minutes": 5})
        assert d["action"] == "isolate" and not pings("lan", "203.0.113.1"), d
        wait(lambda: "Call IT" in sh("curl -s -m 3 http://203.0.113.1/", "lan", check=False).stdout, "the page for the user", 40)
        assert name().stdout.strip() == "192.0.2.1", name()
        assert not reaches("lan", "203.0.113.1", 5001) and not pings("lan", "192.168.20.10")
        assert "Call IT" not in sh("curl -s -m 3 http://192.168.20.1:28068/", "guest", check=False).stdout, "others get the page"
        h = api("GET", f"/status/quarantine-history?device={mac}")
        assert h[0]["outcome"] == "active" and len(h) >= 2, h
        api("DELETE", f"/status/quarantine/{mac}")
        assert pings("lan", "192.168.20.10") and "Call IT" not in sh("curl -s -m 3 http://203.0.113.1/", "lan", check=False).stdout
        p = api("GET", "/status/quarantine-preview")
        assert any(x["device"] == mac and x["rule"] == "attacks" for x in p["devices"]), p
    finally:
        if names: names.terminate()
        commit(lambda c: (c.clear(), c.update(before)))
    assert reaches("lan", "203.0.113.1", 80), "all is as before"


def t_decoy():
    "whoever connects to a decoy raises an alert, and goes into quarantine if that is chosen"
    before = api("GET", "/config/running")
    # A device of its own, because quarantine leaves one alone for an hour after its release.
    usual = sh("cat /sys/class/net/trunk/address", "lan").stdout.strip()
    def become(address):
        sh(f"ip link set trunk address {address}", "lan")
        sh("ip neigh flush to 192.168.1.10", "fw")
        wait(lambda: pings("lan", "192.168.1.1"), "the device with its new address")
    trap = "192.168.1.250"
    alerts = lambda: [e for e in api("GET", "/status/alerts") if e["event"] == "attack" and trap in e["message"]]
    commit(lambda c: c.update(decoy={"enabled": True, "addresses": [trap]}))
    sh(f"ip addr add {trap}/32 dev lan0", "fw", check=False)  # networkd does this
    try:
        become("02:00:00:00:de:01")
        assert pings("lan", trap)
        time.sleep(1)
        assert not alerts(), "a ping is no attack"
        def knock(port):
            return sh(f"timeout 3 bash -c 'exec 3<>/dev/tcp/{trap}/{port}; head -c 7 <&3'", "lan", check=False).stdout
        wait(lambda: knock(22) == "SSH-2.0", "the decoy", 15)
        wait(alerts, "the alert")
        assert "192.168.1.10" in alerts()[0]["message"] and "port 22" in alerts()[0]["message"], alerts()
        seen = lambda: next((s for s in api("GET", "/status/honeypot")["senders"] if s["address"] == "192.168.1.10"), None)
        wait(seen, "the sender in the list")
        assert seen()["zone"] == "inside" and seen()["mac"] and seen()["hits"][0]["port"] == 22, seen()
        sh(f"timeout 5 curl -s -u boss:secret http://{trap}/admin", "lan", check=False)
        wait(lambda: any("User boss" in h["tried"] and "GET /admin" in h["tried"] for h in seen()["hits"]), "what it tried")
        assert "secret" not in json.dumps(seen()), "passwords are not kept"
        assert reaches("lan", "203.0.113.1", 80), "a hit alone blocks nothing"
        made = api("POST", "/policies/from-traffic", {"action": "block", "from": "inside", "to": "outside", "honeypot": True, "apply": True})
        assert made["made"], made
        wait(lambda: not reaches("lan", "203.0.113.1", 80), "the policy to stop the sender", 15)
        api("DELETE", "/status/honeypot/192.168.1.10")
        wait(lambda: reaches("lan", "203.0.113.1", 80), "the sender to leave the object", 15)
        knock(445)
        wait(lambda: not reaches("lan", "203.0.113.1", 80), "a new hit to count without a commit", 15)
        commit(lambda c: (c["decoy"].update(exceptions=["tester"], services=["ssh"]), c["addresses"].append({"name": "tester", "type": "static", "values": ["192.168.1.10"]}),
            c.update(policies=[p for p in c["policies"] if p["name"] != made["policy"]])))
        api("DELETE", "/status/honeypot/192.168.1.10")
        assert knock(22) == "SSH-2.0" and not knock(21)
        time.sleep(1)
        assert not seen(), "an exempt sender is recorded"
        commit(lambda c: [c["decoy"].pop(k) for k in ("exceptions", "services")])
        assert not reaches("lan", trap, 53), "a service of the firewall shows on the decoy"
        assert reaches("lan", "192.168.1.1", 4443) and reaches("lan", "203.0.113.1", 80)
        assert reaches("guest", trap, 445), "from other zones too"
        commit(lambda c: c.update(quarantine={"enabled": True, "zones": ["inside"], "rules": [{"name": "honeypot", "triggers": ["decoy"], "action": "isolate"}]}))
        knock(445)
        wait(lambda: api("GET", "/status/quarantine")["devices"], "the quarantine")
        wait(lambda: not reaches("lan", "203.0.113.1", 80), "the device to be cut off")
    finally:
        commit(lambda c: (c.clear(), c.update(before)))
        sh(f"ip addr del {trap}/32 dev lan0", "fw", check=False)
        become(usual)
    assert reaches("lan", "203.0.113.1", 80), "all is as before"
    wait(lambda: not sh("ss -Hltn sport = :28013", "fw").stdout, "the decoy to stop")


def t_security_check():
    "the use of policies is kept over commits and restarts, and the security check finds what is wrong and proposes a change"
    global fwd
    before = api("GET", "/config/running")
    use = lambda name: next((p for p in api("GET", "/status/policies") if p["name"] == name), {})
    look = lambda draft="": api("GET", "/status/security-check" + draft)
    ids = lambda r: [f["id"] for f in r["findings"] if not f.get("accepted")]
    def rules(c):
        c.setdefault("addresses", []).append({"name": "lan-pc", "type": "static", "values": ["192.168.1.10"]})
        c["policies"].insert(0, {"name": "checked", "from": "inside", "to": "outside", "sources": ["lan-pc"], "services": ["http"], "action": "allow"})
        c["policies"].insert(1, {"name": "same-again", "from": "inside", "to": "outside", "sources": ["lan-pc"], "services": ["http"], "action": "allow", "log": True})
    try:
        commit(rules)
        assert use("checked")["matches"] == 0 and "last" not in use("checked"), use("checked")
        for _ in range(3):
            assert reaches("lan", "203.0.113.1", 80)
        wait(lambda: use("checked")["matches"] == 3, "the matches")
        # The counters start again with the next rules, before the firewall looked at them by itself.
        commit(lambda c: c["system"].update(hostname="counted"))
        now = use("checked")
        assert now["matches"] == 0 and now["total"] == 3 and now["last"], now
        assert reaches("lan", "203.0.113.1", 80)
        wait(lambda: use("checked").get("total") == 4, "the sum")

        r = look()
        assert "never-reached/same-again" in ids(r), ids(r)
        score = r["score"]
        edit(lambda c: next(z for z in c["zones"] if z["name"] == "outside").update(access=["https"]))
        r = look("?draft=true")
        bad = next(f for f in r["findings"] if f["id"] == "management-from-internet/outside")
        assert bad["new"] and bad["importance"] == "high" and r["score"] < min(60, score), r
        assert "management-from-internet/outside" not in ids(look()), "the running configuration is not the draft"
        for f in ("management-from-internet/outside", "never-reached/same-again"):
            d = api("POST", "/config/draft/advice", {"finding": f})
        assert not d["problems"], d["problems"]
        api("POST", "/config/commit", {"revision": d["revision"]})
        r = look()
        assert not {"management-from-internet/outside", "never-reached/same-again"} & set(ids(r)), ids(r)
        assert not reaches("wan", "203.0.113.2", 4443), "the web interface is still open"
        assert reaches("lan", "203.0.113.1", 80) and not use("same-again")

        total = wait(lambda: use("checked").get("total") == 5 and 5, "the last connection")
        fwd.terminate(); fwd.wait()
        fwd = start(fast)
        wait(ready, "kvguardd", 60)
        assert use("checked")["total"] >= total and use("checked")["last"], use("checked")
    finally:
        d = api("GET", "/config/draft")
        d = api("PUT", "/config/draft", {"revision": d["revision"], "config": before})
        api("POST", "/config/commit", {"revision": d["revision"]})


def t_behaviour():
    "a device that scans its network or sends far more than usual raises an alert, and goes into quarantine if that is chosen"
    before = api("GET", "/config/running")
    # A device of its own, because quarantine remembers for an hour what other tests did with the usual one.
    usual, mac = sh("cat /sys/class/net/trunk/address", "lan").stdout.strip(), "02:00:00:00:be:01"
    def become(address):
        sh(f"ip link set trunk address {address}", "lan")
        sh("ip neigh flush dev lan0", "fw")
        wait(lambda: pings("lan", "192.168.1.1"), "the device with its new address")
    found = lambda check: [f for f in api("GET", "/status/behaviour")["findings"] if f["check"] == check and f["device"] == mac]
    alerts = lambda word: [e for e in api("GET", "/status/alerts") if e["event"] == "behaviour" and word in e["message"]]
    on = lambda c: c.update(reporting={"enabled": True}, behaviour={"enabled": True})
    become(mac)
    try:
        commit(lambda c: c.update(behaviour={"enabled": False}))
        commit(on)
        wait(lambda: api("GET", "/status/behaviour")["enabled"], "the start", 40)
        def scan(count):
            sh("bash -c 'for i in $(seq 20 %d); do ping -c1 -W1 192.168.1.$i >/dev/null & done; wait; true'" % (19 + count), "lan")
        scan(30)
        assert not found("scan"), "a few addresses are no scan"
        sh("ip neigh flush dev trunk", "lan")
        scan(80)
        wait(lambda: found("scan"), "the scan of its own network", 15)
        wait(lambda: alerts("192.168.1.10"), "the alert")
        assert reaches("lan", "203.0.113.1", 80), "an alert must not stop anything"
        api("DELETE", f"/status/behaviour/findings/{found('scan')[0]['id']}")
        assert not found("scan")

        # As if the device was known since a week, and sent 1 MB in each hour.
        commit(lambda c: c.update(behaviour={"enabled": False}))
        wait(lambda: not api("GET", "/status/behaviour")["enabled"], "the end", 40)
        file = f"{tmp}/state/behaviour.json"
        s = json.load(open(file))
        today = int(time.time()) // 86400
        s["devices"][mac] = {"addr": "192.168.1.10", "first": "2026-01-01T00:00:00Z", "last": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "countries": {}, "days": [{"n": today - n, "hour": 10**6, "day": 10**7, "watched": True} for n in range(8, 0, -1)]}
        json.dump(s, open(file, "w"))
        commit(lambda c: on(c) or c.update(quarantine={"enabled": True, "zones": ["inside"], "reasons": ["volume"]}))
        wait(lambda: any(d["device"] == mac and d["known"] for d in api("GET", "/status/behaviour")["devices"]), "the known device", 40)
        spawn([sys.executable, "-c", "import socket\ns=socket.create_server(('0.0.0.0',5055))\nwhile 1:\n c=s.accept()[0]\n while c.recv(1<<20): pass\n c.close()"], "wan", "sink")
        wait(lambda: reaches("fw", "203.0.113.1", 5055), "the receiver")
        send = lambda mb: sh(f"timeout 60 bash -c 'head -c {mb}M /dev/zero > /dev/tcp/203.0.113.1/5055'", "lan", timeout=70)
        send(20)
        time.sleep(3)
        assert not found("volume"), "20 MB are not much"
        send(230)
        wait(lambda: found("volume"), "the amount", 90)
        assert "The most in an hour so far was 1 MB" in found("volume")[0]["text"], found("volume")
        wait(lambda: not reaches("lan", "203.0.113.1", 80), "the quarantine", 15)
        assert found("volume")[0]["quarantined"]
        api("DELETE", f"/status/behaviour/findings/{found('volume')[0]['id']}")
        assert reaches("lan", "203.0.113.1", 80), "what is normal stays in quarantine"
    finally:
        if api("GET", "/config/running") != before:
            commit(lambda c: (c.clear(), c.update(before)))
        become(usual)


def t_blocked():
    "a sender outside that keeps guessing passwords is blocked for everything, until it is let back"
    before = api("GET", "/config/running")
    held = lambda: [x["address"] for x in api("GET", "/status/blocked")["senders"]]
    def f(c):
        c["blockAttackers"] = {"enabled": True, "zones": ["outside"], "exceptions": ["friend"]}
        c["addresses"].append({"name": "friend", "type": "static", "values": ["198.51.100.8"]})
        c["policies"][:0] = [{"name": "ping-us", "from": "outside", "to": "firewall", "action": "allow"}]
    commit(f)
    def guess(ns, source, to):
        for _ in range(12):
            sh(f"curl -sk -m 3 --interface {source} -H 'Content-Type: application/json' -d '{{\"username\":\"admin\",\"password\":\"wrong\"}}' https://{to}:4443/api/v1/session", ns, check=False)
    hits = lambda source: sh(f"ping -c1 -W1 -I {source} 203.0.113.2", "wan", check=False).returncode == 0
    try:
        assert hits("198.51.100.7") and hits("198.51.100.8")
        guess("wan", "198.51.100.8", "203.0.113.2")
        guess("wan", "198.51.100.7", "203.0.113.2")
        wait(lambda: held() == ["198.51.100.7"], "the block")
        assert not hits("198.51.100.7") and hits("198.51.100.8"), "the wrong sender is blocked"
        assert not reaches("lan", "198.51.100.7", 80) and reaches("lan", "203.0.113.1", 80)
        why = api("POST", "/tools/policy-test", {"source": "198.51.100.7", "destination": "203.0.113.2", "protocol": "tcp", "port": 4443})
        assert why["action"] == "deny" and "blocked" in why["reason"], why
        commit(lambda c: c["blockAttackers"].update(minutes=30))
        assert not hits("198.51.100.7"), "new rules forgot it"
        api("DELETE", "/status/blocked?address=198.51.100.7")
        assert held() == [] and hits("198.51.100.7")
        api("POST", "/status/blocked", {"address": "2001:db8:1::1"}, want=(422,))
        assert reaches("lan", "2001:db8:1::1"), "IPv6 out"
        api("POST", "/status/blocked", {"address": "192.168.1.10"}, want=(422,))
    finally:
        commit(lambda c: (c.clear(), c.update(before)))


def t_guard():
    "limits of a policy stop floods and scans of one sender, and not the others"
    before = api("GET", "/config/running")
    echo()
    code = """
import socket, sys, time
source, target, ports = sys.argv[1], sys.argv[2], [int(p) for p in sys.argv[3].split(',')]
open_ = []
for p in ports:
    s = socket.socket(socket.AF_INET6 if ':' in target else socket.AF_INET)
    s.settimeout(0.4)
    s.bind((source, 0))
    try:
        s.connect((target, p)); print('open', end=' ')
        if 'close' in sys.argv: s.close(); time.sleep(0.2)
        else: open_.append(s)
    except ConnectionRefusedError: print('refused', end=' ')
    except OSError: print('silent', end=' ')
"""
    def connect(ns, source, target, *ports, how=""):
        return sh(f"{sys.executable} -c {shlex.quote(code)} {source} {target} {','.join(map(str, ports))} {how}", ns).stdout.split()
    limited = lambda name: {e["limit"] for e in api("GET", "/events?kind=policy&limit=500") if e.get("limit") and e.get("policy") == name}
    held = lambda: [x["address"] for x in api("GET", "/status/blocked")["senders"]]
    hits = lambda source: sh(f"ping -c1 -W1 -I {source} 203.0.113.2", "wan", check=False).returncode == 0
    def f(c):
        c["services"] = (c.get("services") or []) + [{"name": "pings", "protocol": "icmp"}, {"name": "pool-port", "protocol": "tcp", "ports": ["9443"]}]
        c["serverPools"] = (c.get("serverPools") or []) + [{"name": "guarded", "servers": [{"name": "one", "address": "192.168.1.10", "port": 80}]}]
        c["policies"][:0] = [
            {"name": "no-scans", "from": "outside", "to": "", "action": "continue", "guard": {"scans": 5, "then": "block", "minutes": 5}},
            {"name": "ping-us", "from": "outside", "to": "firewall", "services": ["pings"], "action": "allow"},
            {"name": "site", "from": "outside", "to": "inside", "services": ["pool-port"], "action": "allow", "sendTo": {"pool": "guarded", "mode": "tcp"}, "guard": {"newPerMinute": 3}},
            {"name": "calm", "from": "inside", "to": "outside", "action": "allow", "guard": {"newPerMinute": 12, "open": 3}}]
    commit(f)
    try:
        # A scan from outside, of ports that no policy allows.
        assert hits("198.51.100.7") and hits("198.51.100.8")
        connect("wan", "198.51.100.8", "203.0.113.2", 1001, 1002, 1003, 1001, 1002, 1003, 1001, 1002, 1003)
        assert held() == [], "somebody who tries the same again is no scanner"
        connect("wan", "198.51.100.7", "203.0.113.2", *range(1001, 1009))
        assert held() == ["198.51.100.7"], held()
        assert not hits("198.51.100.7") and hits("198.51.100.8"), "the wrong sender is blocked"
        assert reaches("lan", "198.51.100.7", 80), "connections to it are cut too"
        wait(lambda: limited("no-scans") == {"scan"}, "the log")
        why = api("POST", "/tools/policy-test", {"source": "198.51.100.7", "destination": "203.0.113.2", "protocol": "tcp", "port": 443})
        assert why["action"] == "deny" and "no-scans" in why["reason"], why
        api("DELETE", "/status/blocked?address=198.51.100.7")
        assert held() == [] and hits("198.51.100.7"), "it is not let back"
        # With IPv6 the whole network of a sender on the internet counts.
        connect("wan", "2001:db8:1::1", "2001:db8:1::2", *range(1001, 1009))
        assert held() == ["2001:db8:1::"], held()
        api("DELETE", "/status/blocked?address=2001:db8:1::")
        # The proxy answers for a pool, if it runs. The limit is before that.
        got = connect("wan", "198.51.100.8", "203.0.113.2", *[9443] * 5)
        assert "silent" not in got[:3] and got[3:] == ["silent"] * 2, got
        # Open connections, and then new ones.
        got = connect("lan", "192.168.1.10", "203.0.113.1", *[5001] * 5)
        assert got == ["open"] * 3 + ["silent"] * 2, got
        wait(lambda: "open" in limited("calm"), "the log")
        # One program for all, as a slow machine would give the limit time to refill between them.
        got = connect("lan", "192.168.1.10", "203.0.113.1", *[80] * 20, how="close")
        assert "open" in got and "silent" in got, got
        wait(lambda: limited("calm") == {"open", "new"}, "the log")
        assert "192.168.1.10" not in held(), "a policy that only limits blocks"
        assert not [e for e in api("GET", "/status/alerts") if "no-scans" in e["message"]], "an alert about the internet"
    finally:
        commit(lambda c: (c.clear(), c.update(before)))
    assert reaches("lan", "203.0.113.1", 80), "all is as before"


def serve_openvpn(name, control="control"):
    """Runs OpenVPN as its unit does, with the file of now."""
    unit = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../packaging/units/kvguard-openvpn@.service")).read()
    run = f"{tmp}/root/run/kvguard-openvpn-{name}"
    os.makedirs(run, exist_ok=True)
    conf = f"{tmp}/openvpn-{name}.conf"
    open(conf, "w").write(generated(f"openvpn-{name}.conf"))
    command = next(l for l in unit.splitlines() if l.startswith("ExecStart=")).split("=", 1)[1]
    command = command.replace("${CREDENTIALS_DIRECTORY}/conf", conf).replace("${RUNTIME_DIRECTORY}/control", f"{run}/{control}")
    return spawn(command.split(), "fw", f"openvpn-{name}")


class OpenvpnPerson:
    """An OpenVPN program elsewhere, which somebody types into."""

    def __init__(self, profile, *answers):
        """The answers are for each question in turn. A function gets the challenge."""
        self.said, self.answers = [], list(answers)
        n = len([f for f in os.listdir(tmp) if f.startswith("person")])
        conf, path = f"{tmp}/person{n}.ovpn", f"{tmp}/person{n}.sock"
        open(conf, "w").write(profile)
        self.log = f"{tmp}/person{n}.log"
        self.p = spawn(["openvpn", "--config", conf, "--dev", "person0", "--dev-type", "tun", "--connect-retry", "1", "2", "--management", path, "unix", "--management-query-passwords", "--management-hold"], "road", f"person{n}")
        wait(lambda: os.path.exists(path), "the OpenVPN of a person")
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(path)
        threading.Thread(target=self.listen, daemon=True).start()
        self.send("state on")

    def send(self, line):
        self.sock.sendall(line.encode() + b"\n")

    def listen(self):
        challenge = ""
        try:
            for l in self.sock.makefile():
                self.said.append(l.strip())
                if l.startswith(">HOLD:"):
                    self.send("hold release")
                if "Verification Failed" in l and "CRV1:" in l:
                    challenge = l.split("CRV1:")[1].split("'")[0]
                elif l.startswith(">PASSWORD:Need 'Auth'") and self.answers:
                    a = self.answers.pop(0)
                    name, password = a(challenge) if callable(a) else a
                    self.send(f'username "Auth" "{name}"'); self.send(f'password "Auth" "{password}"')
        except OSError:
            pass

    def connected(self):
        states = [l for l in self.said if l.startswith(">STATE:")]
        return bool(states) and ",CONNECTED,SUCCESS," in states[-1]

    def up(self):
        try:
            wait(self.connected, "the OpenVPN connection", 30)
        except RuntimeError:
            raise RuntimeError("no OpenVPN connection:\n" + open(self.log).read()[-3000:] + "\n".join(self.said[-20:]))
        return self

    def refused(self, words="AUTH_FAILED"):
        try:
            wait(lambda: words in open(self.log).read(), f"the answer {words}", 30)
        except RuntimeError as e:
            raise RuntimeError(f"{e}:\n" + open(self.log).read()[-3000:] + "\n".join(self.said[-20:]))
        assert not self.connected()
        self.end()

    def end(self):
        self.p.terminate(); self.p.wait()
        self.sock.close()


def t_openvpn():
    "OpenVPN asks for the password and the second factor, and lets in only who may"
    setup_road()
    seed = "JBSWY3DPEHPK3PXP"
    def code():
        h = hmac.new(base64.b32decode(seed), struct.pack(">Q", int(time.time()) // 30), "sha1").digest()
        return f"{(struct.unpack('>I', h[h[-1] & 15:][:4])[0] & 0x7fffffff) % 10**6:06d}"
    def second(challenge):
        _, ident, who, _ = challenge.split(":", 3)
        return base64.b64decode(who).decode(), f"CRV1::{ident}::{code()}"
    keep = json.loads(json.dumps(api("GET", "/config/running")))
    def f(c):
        add_tunnel(c, {"name": "ovpn", "type": "openvpn", "mode": "static", "addresses": ["10.10.0.1/24", "fd00:10::1/64"],
                       "openvpn": {"publicAddress": "203.0.113.2", "clientNetworks": ["192.168.0.0/16", "2001:db8:2::/64"]}})
        c["users"] += [{"name": "olga"}, {"name": "piet"}]
        c["policies"] += [{"name": "ovpn-web", "from": "vpn", "to": "inside", "services": ["http"], "action": "allow"},
                          {"name": "ovpn-olga", "from": "vpn", "to": "guest", "users": ["olga"], "services": ["http"], "action": "allow"},
                          {"name": "to-box", "from": "inside", "to": "vpn", "action": "allow"}]
    running, person = [], None
    client = lambda name, **kw: commit(lambda c: named(named(c["interfaces"], "ovpn")["openvpn"]["clients"], name).update(kw))
    try:
        commit(f)
        for u in ("olga", "piet"):
            api("POST", f"/users/{u}/password", {"password": f"a long password {u}"})
        olga = api("POST", "/vpn/ovpn/clients", {"name": "olga-laptop", "user": "olga"})
        box = api("POST", "/vpn/ovpn/clients", {"name": "box"})
        assert olga["address"] == "10.10.0.2, fd00:10::2", olga
        commit(lambda c: named(named(c["interfaces"], "ovpn")["openvpn"]["clients"], "box").update(networks=["10.60.0.0/24"]))
        running.append(serve_openvpn("ovpn", "later"))
        wait(lambda: sh("ip link show ovpn", "fw", check=False).returncode == 0, "the interface")
        # What networkd does.
        for x in "addr replace 10.10.0.1/24 dev ovpn", "addr replace fd00:10::1/64 dev ovpn nodad", "link set ovpn up", "route replace 10.60.0.0/24 dev ovpn":
            sh("ip " + x, "fw")

        # Somebody who connects before kvguardd listens does not wait a minute for the answer.
        login = ("olga", "a long password olga")
        person = OpenvpnPerson(olga["config"], login, login)
        wait(lambda: "VERIFY OK: depth=0" in open(f"{tmp}/openvpn-ovpn.log").read(), "the first question", 30)
        time.sleep(1)
        assert not person.connected()
        control = f"{tmp}/root/run/kvguard-openvpn-ovpn/"
        os.rename(control + "later", control + "control")
        wait(person.connected, "the answer after the start", 20)
        person.end()

        OpenvpnPerson(olga["config"], ("olga", "wrong")).refused()
        OpenvpnPerson(olga["config"], ("piet", "a long password piet")).refused()
        person = OpenvpnPerson(olga["config"], ("olga", "a long password olga")).up()
        assert seen_as("road", "192.168.1.10", 80) == "10.10.0.2"
        assert seen_as("road", "2001:db8:2::10", 80) == "fd00:10::2", "IPv6 inside"
        assert seen_as("road", "192.168.20.10", 80) == "10.10.0.2", "a policy for the user"
        assert not reaches("road", "192.168.1.10", 8443), "a port without a policy"
        assert not reaches("road", "192.168.1.1", 4443), "the firewall itself"
        p = wait(lambda: (lambda p: p["connected"] and p["rxBytes"] and p)(vpn_peer("ovpn", "olga-laptop")), "the state", 10)
        assert p["endpoint"].startswith("198.51.100.66:") and p["user"] == "olga", p
        assert "a long password" not in open(f"{tmp}/state/openvpn.json").read()
        # The second device of another person does not disturb the first.
        since = p["since"]
        piet = api("POST", "/vpn/ovpn/clients", {"name": "piet-laptop", "user": "piet"}); commit(lambda c: None)
        # A short break of the connection asks for nothing again.
        person.said.append(">STATE:0,RECONNECTING"); person.send("signal SIGUSR1")
        person.up()
        assert len(person.answers) == 0 and reaches("road", "192.168.1.10")
        # Turned off means out, soon.
        client("olga-laptop", disabled=True)
        wait(lambda: not reaches("road", "192.168.1.10", timeout=1), "the end for a disabled device", 15)
        person.end()
        OpenvpnPerson(olga["config"], ("olga", "a long password olga")).refused()
        client("olga-laptop", disabled=False)

        # With a second factor.
        def two(c): named(c["users"], "olga")["twoFactor"] = seed
        commit(two)
        OpenvpnPerson(olga["config"], ("olga", "a long password olga"), lambda c: (second(c)[0], second(c)[1][:-6] + "000000")).refused("CRV1")
        person = OpenvpnPerson(olga["config"], ("olga", "a long password olga"), second).up()
        assert reaches("road", "192.168.1.10")
        commit(lambda c: named(c["users"], "olga").update(disabled=True))
        wait(lambda: not reaches("road", "192.168.1.10", timeout=1), "the end for a disabled user", 15)
        person.end()

        # A device of nobody has only its file, and a network behind it.
        person = OpenvpnPerson(box["config"]).up()
        assert seen_as("lan", "10.60.0.1", 80) == "192.168.1.10", "the network behind a client"
        # Renewed keys need no person either.
        person.said.append(">STATE:0,RECONNECTING"); person.send("signal SIGUSR1")
        person.up()
        # Added again means that the old file is worth nothing.
        def drop(c):
            o = named(c["interfaces"], "ovpn")["openvpn"]; o["clients"] = [x for x in o["clients"] if x["name"] != "box"]
        edit(drop)
        again = api("POST", "/vpn/ovpn/clients", {"name": "box"}); commit(lambda c: None)
        wait(lambda: not reaches("road", "192.168.1.10", timeout=1), "the end for the old file", 15)
        person.end()
        OpenvpnPerson(box["config"]).refused()
        person = OpenvpnPerson(again["config"]).up(); person.end()
        seen = [e["text"] for e in api("GET", "/events?kind=service&part=vpn&limit=200") if "ovpn" in (e.get("text") or "")]
        assert any("olga-laptop is connected to ovpn from 198.51.100.66" in t for t in seen), seen[:20]
    finally:
        for p in running + ([person.p] if person else []):
            p.terminate(); p.wait()
        if edit(lambda c: (c.clear(), c.update(keep)))["changes"]:
            commit(lambda c: None)


def t_openvpn_client():
    "the firewall connects to an OpenVPN server with its file, and a policy sends traffic there"
    setup_road()
    d = f"{tmp}/provider"
    os.makedirs(d)
    sh(f"""cd {d}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -subj /CN=provider-ca -days 30
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout s.key -out s.csr -subj /CN=server.example
printf 'keyUsage=digitalSignature,keyAgreement\nextendedKeyUsage=serverAuth\n' >ext
openssl x509 -req -in s.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out s.crt -days 30 -extfile ext
openvpn --genkey secret ta.key
printf '#!/bin/sh\n[ "$(head -1 $1)" = me ] && [ "$(sed -n 2p $1)" = "pass word #1" ]\n' >check; chmod +x check""")
    read = lambda n: open(f"{d}/{n}").read()
    open(f"{d}/server.conf", "w").write(f"""dev prov0
dev-type tun
server 10.70.0.0 255.255.255.0
topology subnet
port 1194
proto udp
dh none
ca {d}/ca.crt
cert {d}/s.crt
key {d}/s.key
tls-auth {d}/ta.key 0
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify {d}/check via-file
keepalive 2 8
push "redirect-gateway def1"
push "route 10.60.0.0 255.255.255.0"
push "dhcp-option DNS 10.70.0.1"
""")
    bad = f"{d}/was-run"
    profile = f"""client
dev tun
proto udp
remote 198.51.100.66 1194
auth-user-pass
remote-cert-tls server
key-direction 1
script-security 2
up "/bin/touch {bad}"
plugin {d}/evil.so
<ca>
{read("ca.crt")}</ca>
<tls-auth>
{read("ta.key")}</tls-auth>
"""
    keep = json.loads(json.dumps(api("GET", "/config/running")))
    running = []
    try:
        running.append(spawn(["openvpn", "--config", f"{d}/server.conf"], "road", "provider"))
        got = api("POST", "/vpn/provider/file", {"file": profile, "zone": "vpn"})
        assert got["needsPassword"] and any("plugin, script-security, up" in n for n in got["notes"]), got
        def f(c):
            named(c["interfaces"], "provider")["openvpn"].update(username="me", password="wrong", remoteNetworks=["10.60.0.0/24"])
            c["policies"].append({"name": "to-provider", "from": "inside", "to": "vpn", "action": "allow", "sender": {"use": "outgoing"}})
        commit(f)
        running.append(serve_openvpn("provider"))
        state = lambda: next(s for s in api("GET", "/status/vpn") if s["interface"] == "provider")
        wait(lambda: "refused the user name" in (state().get("error") or ""), "the refusal of the password", 30)
        commit(lambda c: named(c["interfaces"], "provider")["openvpn"].update(password="pass word #1"))
        running.pop().terminate()
        running.append(serve_openvpn("provider"))
        st = wait(lambda: (lambda s: s["peers"][0]["connected"] and s.get("addresses") and s)(state()), "the connection", 30)
        assert st["addresses"] == ["10.70.0.2"] and st["offered"] == ["0.0.0.0/0", "10.60.0.0/24"], st
        sh("ip link set provider up", "fw"); sh("ip route replace 10.60.0.0/24 dev provider", "fw")  # what networkd does
        wait(lambda: "10.70.0.2/32" in sh("ip addr show provider", "fw").stdout, "the address")
        assert "provider" not in sh("ip route show default", "fw").stdout, "the server took the internet traffic"
        assert seen_as("lan", "10.60.0.1", 80) == "10.70.0.2", "through the tunnel"
        sh("ip route replace 192.168.1.0/24 dev prov0", "road")
        assert not sh("nc -z -w 2 192.168.1.10 80", "road", check=False).returncode == 0, "the provider reaches in"
        assert not os.path.exists(bad), "a program named in the file ran"
    finally:
        for p in running:
            p.terminate(); p.wait()
        if edit(lambda c: (c.clear(), c.update(keep)))["changes"]:
            commit(lambda c: None)


def t_ipsec():
    "an IPsec site and an IPsec user reach what a policy allows and nothing else"
    setup_road()
    # The package installs these two. Only once, as writing over a library in use crashes its program.
    shutil.copy(f"{bins}/kvguard-mlkem.so", "/usr/lib/ipsec/plugins/libstrongswan-kvguard-mlkem.so")
    shutil.copy("packaging/files/strongswan-mlkem.conf", "/etc/strongswan.d/charon/kvguard-mlkem.conf")
    root, road = f"{tmp}/root", f"{tmp}/road"
    running = [charon("fw", root), charon("road", road)]
    try:
        # A site, with another firewall that has a plain policy-based tunnel.
        site = """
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
"""
        open(f"{road}/etc/swanctl/conf.d/site.conf", "w").write(site)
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
        # The other side cannot do post-quantum key exchange, until it is told to.
        assert vpn_peer("branch", "branch")["postQuantum"] is False
        commit(lambda c: named(c["interfaces"], "branch")["ipsec"].update(postQuantum="required"))
        time.sleep(3)
        assert not vpn_peer("branch", "branch")["connected"] and not reaches("lan", "10.60.0.1"), "required, but the tunnel came up without it"
        open(f"{road}/etc/swanctl/conf.d/site.conf", "w").write(site.replace("ecp384", "ecp384-ke1_mlkem768"))
        ok, out = swanctl("road", road, "--load-all", "--noprompt"); assert ok, out
        ok, out = swanctl("road", road, "--initiate", "--child", "fw", "--timeout", "20"); assert ok, out
        wait(lambda: vpn_peer("branch", "branch").get("postQuantum"), "the site with post-quantum keys", 30)
        assert reaches("lan", "10.60.0.1")
        # It stays so when the keys are renewed, for the connection and its traffic.
        for what in ("--child", "--ike"):
            ok, out = swanctl("road", road, "--rekey", what, "fw"); assert ok, out
            wait(lambda: reaches("lan", "10.60.0.1", timeout=1), "the site after new keys", 15)
        sas = ""
        def renewed():
            nonlocal sas
            sas = swanctl("road", road, "--list-sas")[1]
            return sas.count("KE1_ML_KEM_768") == 2 and sas.count("ESTABLISHED") == 1
        wait(renewed, "post-quantum keys for both", 15)
        assert vpn_peer("branch", "branch")["postQuantum"], sas
        commit(lambda c: drop_tunnel(c, "branch"))
        sh("ip link del branch", "fw")
        os.remove(f"{road}/etc/swanctl/conf.d/site.conf")

        # A person, with a user name, a password and an address from the pool.
        def g(c):
            add_tunnel(c, {"name": "people", "type": "ipsec", "mode": "static", "addresses": ["10.9.0.1/24"], "ipsec": {
                "role": "users", "serverName": "203.0.113.2", "addressPool": "10.9.0.0/24", "addressPoolIpv6": "fd00:9::/64", "localNetworks": ["192.168.1.0/24", "2001:db8:2::/64"]}})
            c["policies"].append({"name": "people-web", "from": "vpn", "to": "inside", "services": ["http"], "action": "allow"}) if not any(p["name"] == "vpn-web" for p in c["policies"]) else None
        edit(g)
        client = api("POST", "/vpn/people/clients", {"name": "anna"})
        commit(lambda c: None)
        xfrm_interface("people"); sh("ip addr add 10.9.0.1/24 dev people", "fw")
        sh("ip route add fd00:9::/64 dev people", "fw")  # networkd does this
        os.makedirs(f"{road}/etc/swanctl/x509ca", exist_ok=True)
        c = Unix("kvguard"); c.request("GET", "/api/v1/vpn/ca")
        open(f"{road}/etc/swanctl/x509ca/fw.pem", "wb").write(c.getresponse().read())
        open(f"{road}/etc/swanctl/conf.d/person.conf", "w").write("""
connections { home { version = 2
 remote_addrs = 203.0.113.2
 vips = 0.0.0.0, ::
 local { auth = eap-mschapv2
  id = "%(username)s"
  eap_id = "%(username)s" }
 remote { auth = pubkey
  id = %(server)s }
 children { home { remote_ts = 192.168.1.0/24, 2001:db8:2::/64 } } } }
secrets { eap { id = "%(username)s"
 secret = "%(password)s" } }
""" % client)
        ok, out = swanctl("road", road, "--load-all", "--noprompt"); assert ok, out
        ok, out = swanctl("road", road, "--initiate", "--child", "home", "--timeout", "20"); assert ok, out
        assert seen_as("road", "192.168.1.10", 80) == "10.9.0.2", out
        assert seen_as("road", "2001:db8:2::10", 80) == "fd00:9::1:0", out
        assert not reaches("road", "192.168.1.10", 8443) and not reaches("road", "2001:db8:2::10", 8443)
        p = vpn_peer("people", "anna")
        assert p["connected"] and p["addresses"] == ["10.9.0.2", "fd00:9::1:0"], p
        # A chosen certificate, from an authority below one that the device knows.
        sh(f"""cd {tmp} && openssl req -x509 -newkey rsa:2048 -nodes -days 9 -subj /CN=company -keyout company.key -out company.pem
openssl req -newkey rsa:2048 -nodes -subj /CN=company-firewalls -keyout below.key -out below.csr
printf 'basicConstraints=critical,CA:TRUE\\nkeyUsage=critical,keyCertSign\\n' >below.ext && openssl x509 -req -in below.csr -CA company.pem -CAkey company.key -CAcreateserial -days 9 -extfile below.ext -out below.pem""")
        def chosen(c):
            c["authorities"] = [{"name": "company", "type": "own", "chain": open(f"{tmp}/below.pem").read(), "key": open(f"{tmp}/below.key").read()}]
            c["certificates"] = [{"name": "vpn", "domains": ["203.0.113.2"], "challenge": "own-authority", "authority": "company", "keyType": "rsa2048"}]
            named(c["interfaces"], "people")["ipsec"]["certificate"] = "vpn"
        commit(chosen)
        swanctl("road", road, "--terminate", "--ike", "home")
        shutil.copy(f"{tmp}/company.pem", f"{road}/etc/swanctl/x509ca/fw.pem")
        ok, out = swanctl("road", road, "--flush-certs"); assert ok, out
        ok, out = swanctl("road", road, "--load-all", "--noprompt"); assert ok, out
        ok, out = swanctl("road", road, "--initiate", "--child", "home", "--timeout", "20"); assert ok, out
        assert "company-firewalls" in out and seen_as("road", "192.168.1.10", 80) == "10.9.0.2", out
        commit(lambda c: (named(c["interfaces"], "people")["ipsec"].update(clients=[]), named(c["interfaces"], "people")["ipsec"].pop("certificate"), c.pop("certificates"), c.pop("authorities")))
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
        running.append(tailscaled("fw", "ts0", f"{tmp}/root/etc/kvguard/generated/tailscale.json", f"{tmp}/root/run/kvguard-tailscale"))
        status = lambda: next(s for s in api("GET", "/status/vpn") if s["interface"] == "ts0")
        url = wait(lambda: status().get("loginUrl"), "the address to sign in", 60)
        assert "not registered on the Headscale server" in status()["error"], status()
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
        # The status can be a moment behind the tunnel.
        phone = wait(lambda: tailscale_api(road, "GET", "status")["Self"]["TailscaleIPs"], "the address of the device", 30)[0]
        assert seen_as("road", "192.168.1.10", 80) == phone, "the address of the device is hidden"
        assert not reaches("road", "192.168.1.10", 8443), "a port without a policy"
        assert not reaches("road", "192.168.1.1", 4443) and not reaches("road", status()["addresses"][0], 4443), "the firewall itself"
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
    ns, inner = "kvguard-cloudflared", "10.255.77.2"
    token = base64.b64encode(json.dumps({"a": "1" * 32, "t": "11111111-2222-3333-4444-555555555555", "s": base64.b64encode(b"x" * 32).decode()}).encode()).decode()
    listen("wan", 7844, "cloudflare")
    def f(c):
        add_tunnel(c, {"name": "cf0", "type": "cloudflared", "mode": "static", "addresses": ["10.255.77.1/30"], "cloudflared": {"token": token}}, "cloudflare")
        named(c["zones"], "cloudflare")["access"] = ["dns"]
    commit(f)
    # What the service manager and networkd do.
    env = " ".join(l.strip() for l in open(f"{tmp}/root/etc/kvguard/generated/cloudflared.env") if not l.startswith("#"))
    net = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../packaging/files/cloudflared-net")
    sh(f"nsenter --net=/run/netns/fw env {env} {net} up"); sh("ip addr add 10.255.77.1/30 dev cf0", "fw")
    status = lambda: next(s for s in api("GET", "/status/vpn") if s["interface"] == "cf0")
    assert "does not answer" in status()["error"], status()
    file = f"{tmp}/root/etc/kvguard/generated/cloudflared.token"
    dns = f"{tmp}/root/etc/kvguard/generated/cloudflared.resolv"
    p = spawn(["sh", "-c", f'mount --bind {dns} /etc/resolv.conf && exec "$@"', "sh", f"{bins}/cloudflared", "tunnel", "--no-autoupdate", "--metrics", f"{inner}:20241", "--edge", "203.0.113.1:7844", "--protocol", "http2", "run", "--token-file", file], ns, "cloudflared")
    dns_server = None
    try:
        wait(lambda: "Not connected" in status()["error"], "its state", 60)
        assert not reaches(ns, "203.0.113.1", 7844) and not reaches(ns, "192.168.1.10"), "it gets out without a policy"
        if not reaches("fw", "10.255.77.1", 53):  # only another test starts dnsmasq
            dns_server = listen("fw", 53, "dns")
            wait(lambda: reaches("fw", "10.255.77.1", 53), "a DNS server")
        assert reaches(ns, "10.255.77.1", 53), "no DNS"
        assert not reaches(ns, "10.255.77.1", 4443), "the firewall itself"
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
        if dns_server:  # dnsmasq of later tests needs the port
            dns_server.terminate(); dns_server.wait()
        sh(f"nsenter --net=/run/netns/fw {net} down")
    assert sh("ip link show cf0", "fw", check=False).returncode, "the interface is still there"


def publisher(name, interface, program):
    """Does what the service manager and networkd do for a program that publishes services.
    Returns its namespace and a function that ends it."""
    ns, generated = f"kvguard-{name}", f"{tmp}/root/etc/kvguard/generated"
    env = " ".join(l.strip() for l in open(f"{generated}/{name}.env") if not l.startswith("#"))
    net = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../packaging/files/cloudflared-net")
    sh(f"nsenter --net=/run/netns/fw env NS={ns} {env} {net} up"); sh(f"ip addr add {own(interface)} dev {interface}", "fw")
    running = [spawn(["sh", "-c", f'mount --bind {generated}/{name}.resolv /etc/resolv.conf && exec "$@"', "sh", *program], ns, name)]
    def end():
        for p in running:  # dnsmasq of later tests needs the port
            p.terminate(); p.wait()
        sh(f"nsenter --net=/run/netns/fw env NS={ns} {net} down")
        assert sh(f"ip link show {interface}", "fw", check=False).returncode, "the interface is still there"
    gateway = own(interface).split("/")[0]
    if not reaches("fw", gateway, 53):  # only another test starts dnsmasq
        running.append(listen("fw", 53, "dns"))
        wait(lambda: reaches("fw", gateway, 53), "a DNS server")
    return ns, end


def own(interface):
    return named(api("GET", "/config/running")["interfaces"], interface)["addresses"][0]


def server_certificate(address):
    """Makes a certificate for a server on the internet and returns its file and that of its key."""
    at = f"{tmp}/server-{address}"
    if not os.path.exists(at + ".pem"):
        sh(f"openssl req -x509 -newkey rsa:2048 -nodes -days 9 -subj /CN={address} -addext subjectAltName=IP:{address} -keyout {at}.key -out {at}.pem")
    return at + ".pem", at + ".key"


def vpn_status(interface):
    return next(s for s in api("GET", "/status/vpn") if s["interface"] == interface)


def published_through(name, inner, address, port):
    """Checks that a published service follows the policies of the zone that is called like the program."""
    ns = f"kvguard-{name}"
    assert not reaches("road", address, port) or not seen_as("road", address, port), "published without a policy"
    commit(lambda c: c["policies"].append({"name": f"{name}-web", "from": name, "to": "inside", "services": ["http"], "action": "allow"}))
    wait(lambda: seen_as("road", address, port) == inner, "the published service", 30)
    assert not reaches(ns, "192.168.1.10", 8443), "a port without a policy"
    assert reaches(ns, inner.rsplit(".", 1)[0] + ".1", 53) and not reaches(ns, inner.rsplit(".", 1)[0] + ".1", 4443), "the firewall itself"


def t_pangolin():
    "a Pangolin server reaches services through Newt only as the policies say, and never the firewall itself"
    setup_road()
    # WireGuard answers from the first address of the machine, so the server is at that one.
    cert, key = server_certificate("203.0.113.1")
    server = spawn([f"{bins}/pangolin-standin", "203.0.113.1:8444", cert, key, "testsite", "testsecret", "192.168.1.10:80"], "wan", "pangolin-server")
    def f(c):
        add_tunnel(c, {"name": "pg0", "type": "pangolin", "mode": "static", "addresses": ["10.255.78.1/30"],
                       "pangolin": {"endpoint": "https://203.0.113.1:8444", "siteId": "testsite", "secret": "testsecret"}}, "pangolin")
        named(c["zones"], "pangolin")["access"] = ["dns"]
    commit(f)
    health = f"{tmp}/root/run/kvguard-pangolin/health"
    os.makedirs(os.path.dirname(health), exist_ok=True)
    assert "does not answer" in vpn_status("pg0")["error"], vpn_status("pg0")
    _, end = publisher("pangolin", "pg0", ["env", "NEWT_SYSTEM_SUBSTRATE=CONTAINER", f"SSL_CERT_FILE={cert}", f"{bins}/newt", "--config-file",
                                           f"{tmp}/root/etc/kvguard/generated/pangolin.json", "--health-file", health])
    try:
        wait(lambda: "Not connected" in vpn_status("pg0").get("error", ""), "its state", 30)
        commit(lambda c: c["policies"].append({"name": "pangolin-out", "from": "pangolin", "to": "outside", "action": "allow"}))
        wait(lambda: not vpn_status("pg0").get("error"), "the connection to the server", 60)
        published_through("pangolin", "10.255.78.2", "203.0.113.1", 8081)
        # The server in the test sends its text without reading, so only that direction counts.
        p = named(vpn_status("pg0")["peers"], "Pangolin")
        assert p["connected"] and p["txBytes"], p
        # The stand-in asks for a shell as root whenever a site connects.
        log = open(f"{tmp}/pangolin-server.log").read()
        assert "credential store not initialized" in log, log
        assert not reaches("lan", "10.255.78.2", 20242), "others can ask for its state"
        commit(lambda c: drop_tunnel(c, "pg0"))
    finally:
        server.terminate()
        end()


def t_ngrok():
    "ngrok publishes HTTP and TCP services as the policies say, and the status has their public addresses"
    setup_road()
    cert, key = server_certificate("198.51.100.65")
    server = spawn([f"{bins}/ngrok-standin", "198.51.100.65:4443", cert, key, "testtoken1", "18080"], "wan", "ngrok-server")
    def f(c):
        add_tunnel(c, {"name": "ng0", "type": "ngrok", "mode": "static", "addresses": ["10.255.79.1/30"], "ngrok": {"authtoken": "testtoken1", "endpoints": [
            {"name": "raw", "protocol": "tcp", "address": "192.168.1.10", "port": 80}]}}, "ngrok")
        named(c["zones"], "ngrok")["access"] = ["dns"]
    commit(f)
    assert "does not answer" in vpn_status("ng0")["error"], vpn_status("ng0")
    _, end = publisher("ngrok", "ng0", [f"{bins}/kvguard-ngrok", "-config", f"{tmp}/root/etc/kvguard/generated/ngrok.json", "-server", "198.51.100.65:4443", "-ca", cert])
    try:
        wait(lambda: "Not connected" in vpn_status("ng0").get("error", ""), "its state", 30)
        commit(lambda c: c["policies"].append({"name": "ngrok-out", "from": "ngrok", "to": "outside", "action": "allow"}))
        p = wait(lambda: not vpn_status("ng0").get("error") and named(vpn_status("ng0")["peers"], "raw"), "the connection to ngrok", 90)
        assert p["connected"] and p["endpoint"] == "tcp://198.51.100.65:18080", p
        published_through("ngrok", "10.255.79.2", "198.51.100.65", 18080)
        wait(lambda: named(vpn_status("ng0")["peers"], "raw")["txBytes"], "the counted traffic", 20)
        assert not reaches("lan", "10.255.79.2", 20243), "others can ask for its state"
        commit(lambda c: drop_tunnel(c, "ng0"))
    finally:
        server.terminate()
        end()


def zerotier(home, method, path, body=None, ns="road"):
    """Calls the API of a ZeroTier node in another network namespace."""
    token = open(f"{home}/authtoken.secret").read().strip()
    data = f" -d '{json.dumps(body)}'" if body is not None else ""
    out = sh(f"curl -s -m 5 --noproxy 127.0.0.1 -X {method} -H 'X-ZT1-Auth: {token}'{data} http://127.0.0.1:9993{path}", ns, check=False).stdout
    return json.loads(out) if out.strip().startswith(("{", "[")) else None


def t_zerotier():
    "a ZeroTier member reaches what a policy allows, and the controller cannot send other traffic into the network"
    setup_road()
    packaging = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../packaging/files")
    # A node that is the controller, a member, and the root that all others know.
    road, home = f"{tmp}/road-zerotier", f"{tmp}/root/var/lib/kvguard/zerotier"
    idtool = lambda *a: subprocess.run(["zerotier-idtool", *a], executable=f"{bins}/zerotier-controller", cwd=road, check=True, capture_output=True, text=True).stdout
    os.makedirs(f"{road}/moons.d"); os.makedirs(f"{home}/moons.d")
    idtool("generate", "identity.secret", "identity.public")
    moon = json.loads(idtool("initmoon", "identity.public"))
    moon["roots"][0]["stableEndpoints"] = ["198.51.100.66/9993"]
    json.dump(moon, open(f"{road}/moon.json", "w"))
    idtool("genmoon", "moon.json")
    made = next(f for f in os.listdir(road) if f.endswith(".moon"))
    for d in (road, home):
        shutil.copy(f"{road}/{made}", f"{d}/moons.d/{made}")
    node = open(f"{road}/identity.public").read()[:10]
    network = node + "000001"
    running = [spawn([f"{bins}/zerotier-controller", "-U", road], "road", "zerotier-road")]
    try:
        wait(lambda: os.path.exists(f"{road}/authtoken.secret") and zerotier(road, "GET", "/status"), "the controller", 30)
        assert zerotier(road, "POST", f"/controller/network/{network}", {
            "name": "test", "private": True, "v4AssignMode": {"zt": True}, "ipAssignmentPools": [{"ipRangeStart": "10.147.17.10", "ipRangeEnd": "10.147.17.20"}],
            "routes": [{"target": "10.147.17.0/24", "via": None}, {"target": "192.168.1.0/24", "via": "10.147.17.1"}, {"target": "203.0.113.0/25", "via": "10.147.17.2"}]})
        zerotier(road, "POST", f"/network/{network}", {})
        zerotier(road, "POST", f"/controller/network/{network}/member/{node}", {"authorized": True, "ipAssignments": ["10.147.17.2"]})
        def f(c):
            add_tunnel(c, {"name": "zt0", "type": "zerotier", "mode": "none", "zerotier": {"networkId": network, "networks": ["10.147.17.0/24"]}}, "zerotier")
            c["policies"].append({"name": "zerotier-web", "from": "zerotier", "to": "inside", "services": ["http"], "action": "allow"})
        commit(f)
        assert "does not answer" in vpn_status("zt0")["error"], vpn_status("zt0")
        sh(f"{packaging}/zerotier-networks {home} {tmp}/root/etc/kvguard/generated")
        running.append(spawn([f"{bins}/zerotier-one", "-U", home], "fw", "zerotier-fw"))
        own = wait(lambda: "Authorize" in vpn_status("zt0").get("error", "") and vpn_status("zt0")["nodeId"], "the controller to refuse the firewall", 90)
        zerotier(road, "POST", f"/controller/network/{network}/member/{own}", {"authorized": True, "ipAssignments": ["10.147.17.1"]})
        wait(lambda: vpn_status("zt0").get("addresses") == ["10.147.17.1/24"] and not vpn_status("zt0").get("error"), "the firewall to join", 90)
        wait(lambda: reaches("road", "192.168.1.10"), "the tunnel", 60)
        assert seen_as("road", "192.168.1.10", 80) == "10.147.17.2"
        assert not reaches("road", "192.168.1.10", 8443), "a port without a policy"
        assert not reaches("road", "192.168.1.1", 4443) and not reaches("road", "10.147.17.1", 4443), "the firewall itself"
        assert not reaches("lan", "10.147.17.2"), "the way back needs its own policy"
        routes = sh("ip route show dev zt0", "fw").stdout
        assert "10.147.17.0/24" in routes and "203.0.113" not in routes, routes
        p = named(vpn_status("zt0")["peers"], f"{node} (controller)")
        assert p["connected"] and p["endpoint"] == "198.51.100.66:9993", p
        # It is not in a network any more that the configuration does not have.
        commit(lambda c: drop_tunnel(c, "zt0"))
        assert not reaches("wan", "203.0.113.2", 9993, udp=False), "the port of the service"
    finally:
        for p in running:
            p.terminate()


def t_headscale():
    "the firewall and a device join a real Headscale server, and the policies decide"
    setup_road()
    at, url = f"{tmp}/headscale", "https://198.51.100.65:8445"
    os.makedirs(at)
    cert, key = server_certificate("198.51.100.65")
    json.dump({"server_url": url, "listen_addr": "198.51.100.65:8445", "metrics_listen_addr": "", "tls_cert_path": cert, "tls_key_path": key,
               "noise": {"private_key_path": f"{at}/noise.key"}, "prefixes": {"v4": "100.64.0.0/10", "v6": "fd7a:115c:a1e0::/48"},
               "derp": {"server": {"enabled": True, "region_id": 999, "region_code": "test", "region_name": "test", "stun_listen_addr": "198.51.100.65:3478",
                                   "private_key_path": f"{at}/derp.key", "automatically_add_embedded_derp_region": True, "ipv4": "198.51.100.65"},
                        "urls": [], "paths": [], "auto_update_enabled": False},
               "disable_check_updates": True, "database": {"type": "sqlite", "sqlite": {"path": f"{at}/db.sqlite"}},
               "unix_socket": f"{at}/headscale.sock", "dns": {"magic_dns": False, "override_local_dns": False, "base_domain": "tail.example.com"}}, open(f"{at}/config.yaml", "w"))
    admin = lambda what: json.loads(sh(f"{bins}/headscale -c {at}/config.yaml {what} -o json", "wan").stdout)
    running = [spawn([f"{bins}/headscale", "-c", f"{at}/config.yaml", "serve"], "wan", "headscale")]
    os.environ["SSL_CERT_FILE"] = cert
    try:
        wait(lambda: os.path.exists(f"{at}/headscale.sock") and reaches("wan", "198.51.100.65", 8445), "Headscale", 30)
        user = admin("users create home")["id"]
        auth = lambda: admin(f"preauthkeys create --user {user}")["key"]
        def f(c):
            add_tunnel(c, {"name": "ts0", "type": "tailscale", "mode": "none", "tailscale": {"serverUrl": url, "authKey": auth(), "networks": ["192.168.1.0/24"]}}, "headscale")
            c["policies"].append({"name": "headscale-web", "from": "headscale", "to": "inside", "services": ["http"], "action": "allow"})
        commit(f)
        running.append(tailscaled("fw", "ts0", f"{tmp}/root/etc/kvguard/generated/tailscale.json", f"{tmp}/root/run/kvguard-tailscale"))
        wait(lambda: vpn_status("ts0").get("addresses") and not vpn_status("ts0").get("error"), "the firewall to join", 60)
        fw = admin("nodes list")[0]["id"]
        admin(f"nodes approve-routes --identifier {fw} --routes 192.168.1.0/24")
        road = f"{tmp}/road-headscale"
        json.dump({"Version": "alpha0", "Hostname": "laptop", "ServerURL": url, "AuthKey": auth(), "acceptRoutes": True, "acceptDNS": False}, open(f"{tmp}/laptop.json", "w"))
        running.append(tailscaled("road", "ts0", f"{tmp}/laptop.json", road))
        wait(lambda: reaches("road", "192.168.1.10"), "the tunnel", 90)
        laptop = tailscale_api(road, "GET", "status")["Self"]["TailscaleIPs"][0]
        assert seen_as("road", "192.168.1.10", 80) == laptop
        assert not reaches("road", "192.168.1.10", 8443) and not reaches("road", vpn_status("ts0")["addresses"][0], 4443)
        assert named(vpn_status("ts0")["peers"], "laptop")["connected"]
        commit(lambda c: drop_tunnel(c, "ts0"))
    finally:
        os.environ.pop("SSL_CERT_FILE", None)
        for p in running:
            p.terminate()


def offloaded(client, target, server="wan"):
    """Sends traffic and waits until the connection is in the flow table."""
    spawn(["iperf3", "-s", "-1", "-p", "5201"], server, "iperf-server")
    wait(lambda: ":5201" in sh("ss -ltn", server).stdout, "iperf3", 30)
    p = spawn(["iperf3", "-c", target, "-t", "8"], client, "iperf-client")
    seen = ""
    while p.poll() is None and "OFFLOAD" not in seen:
        seen = sh("conntrack -L -p tcp --dport 5201", "fw").stdout or seen
        time.sleep(0.2)
    code = p.wait()
    assert "OFFLOAD" in seen, seen or "no connection"
    assert code == 0, "iperf3 failed"


# As in the image of the module.
suricata = ["env", f"LD_PRELOAD={bins}/large-packets.so", "suricata"]


def t_ips():
    "policies find attacks or stop them, name themselves in the log, and act as chosen without the engine"
    run, rules = f"{tmp}/root/run/kvguard/ips", f"{tmp}/root/var/cache/kvguard/ips"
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
        conf = open(f"{tmp}/root/etc/kvguard/generated/ips-{mode}.yaml").read().replace("/run/kvguard/ips", run).replace("/var/cache/kvguard/ips", rules)
        open(f"{tmp}/ips-{mode}.yaml", "w").write(conf)
        first = 100 if mode == "block" else 200
        n = min(os.cpu_count(), 32)
        engines[mode] = spawn(suricata + ["-c", f"{tmp}/ips-{mode}.yaml", "-q", f"{first}:{first + n - 1}" if n > 1 else str(first), "--runmode", "workers"], "fw", f"suricata-{mode}")
    state = lambda: {e["mode"]: e for e in api("GET", "/status/ips")["engines"]}
    wait(lambda: os.path.exists(rules + "/block.rules"), "the signatures", 30)
    engine("block"); engine("detect")
    wait(lambda: all(e["running"] and e["signatures"] == 3 for e in state().values()), "the engines", 90)
    assert state()["block"]["blocking"] == 1 and state()["detect"]["blocking"] == 0, state()

    assert get(seven, "/") and get(eight, "/")
    assert not get(seven, "/attack"), "the attack got through"
    assert get(eight, "/attack") and get(seven, "/minor")
    # A request in pieces, and one deep inside a packet that is larger than the
    # line carries, as the kernel makes them.
    def send(*pieces):
        code = f"""
import socket, time
s = socket.create_connection(("{seven}", 8088), 3); s.settimeout(3)
got = b""
try:
    for p in {pieces!r}: s.sendall(p.encode()); time.sleep(0.3)
    while got.count(b"ok") < 2: got += s.recv(9999) or 1 / 0
except (OSError, ZeroDivisionError): pass
print(got.count(b"ok"))
"""
        return int(sh(f"{sys.executable} -c {shlex.quote(code)}", "lan").stdout)
    request = lambda path, more="": f"GET {path} HTTP/1.1\r\nHost: x\r\n{more}\r\n"
    padding = "X-Padding: " + "x" * 8000 + "\r\n"
    whole = send("GET /fi", "ne HTTP/1.1\r\nHost: x\r\n\r\n"), send(request("/", padding) + request("/fine"))
    assert whole == (1, 2), f"harmless requests were stopped: {whole}"
    assert send("GET /att", "ack HTTP/1.1\r\nHost: x\r\n\r\n") == 0, "an attack in two parts got through"
    assert send(request("/", padding) + request("/attack")) == 0, "an attack inside a large packet got through"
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

    # Together with the apps, the engine first sees a connection at its first data.
    def apps(c):
        c["system"]["identifyApps"] = True
        named(c["policies"], "stop")["apps"] = ["web"]
    commit(apps)
    p = spawn([f"{bins}/kvguard-apps", "-apps", f"{tmp}/root/etc/kvguard/generated/apps.json"], "fw", "kvguard-apps")
    # Until it listens, the app is unknown and "stop" does not apply. On a real
    # firewall it starts before the rules.
    queues = lambda: {l.split()[0] for l in sh("cat /proc/net/netfilter/nfnetlink_queue", "fw").stdout.splitlines()}
    wait(lambda: {"300", "301"} <= queues(), "the classifier")
    assert get(seven, "/")
    last = log()[0]["id"]
    assert get(eight, "/") and get(eight, "/attack")
    assert not get(seven, "/attack"), "with apps, the attack got through"
    assert send("GET /att", "ack HTTP/1.1\r\nHost: x\r\n\r\n") == 0, "with apps, an attack in two parts got through"
    try:
        wait(lambda: {(e.get("policy"), e["action"], e.get("app")) for e in log(kind="ips", after=last)} == {("stop", "block", "web"), ("look", "alert", "web")}, "alerts with their app")
    except RuntimeError:
        raise RuntimeError(f"wrong alerts with apps: {log(after=last)}")
    def no_apps(c):
        del c["system"]["identifyApps"], named(c["policies"], "stop")["apps"]
    commit(no_apps)
    p.terminate()
    assert get(seven, "/") and not get(seven, "/attack")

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
    assert api("GET", "/status/ips")["engines"] == [] and not os.path.exists(f"{tmp}/root/etc/kvguard/generated/ips-block.yaml")
    for e in engines.values(): e.terminate()


def t_decrypt():
    "chosen policies look into encrypted connections, exceptions stay untouched, and the log tells which is which"
    run, rules, d = f"{tmp}/root/run/kvguard/ips", f"{tmp}/root/var/cache/kvguard/ips", tempfile.mkdtemp(dir=tmp)
    real, ours, seven, eight, six = f"{d}/real.pem", f"{d}/ours.pem", "198.51.100.7", "198.51.100.8", "2001:db8:1::1"
    open(d + "/test.rules", "w").write('alert http any any -> any any (msg:"TEST hidden"; flow:established,to_server; http.uri; content:"/attack"; metadata:signature_severity Major; sid:9000011; rev:1;)\n')
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=real -keyout {d}/ca.key -out {real}")
    sh(f"openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=site.test -keyout {d}/site.key -out {d}/site.csr")
    open(d + "/ext", "w").write("subjectAltName=DNS:site.test,DNS:private.test,DNS:other.test")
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
        c["domainLists"] = [{"name": "private", "domains": ["private.test"]}, {"name": "outer", "members": ["private"]}]
        c["decryption"] = {"enabled": True, "exceptHosts": ["outer"], "ports": ["https", "8443"]}
        c["addresses"] += [{"name": "eight", "type": "static", "values": [eight]}, {"name": "me", "type": "static", "values": ["192.168.1.10"]}]
        c["policies"][:0] = [{"name": "plain", "from": "inside", "to": "outside", "destinations": ["eight"], "action": "allow"}, {**policy, "name": "open"}]
    commit(f)
    os.makedirs(f"{tmp}/root/run/kvguard-decrypt", exist_ok=True)
    mine.append(spawn(["env", f"SSL_CERT_FILE={real}", f"{bins}/kvguard-decrypt", "-config", f"{tmp}/root/etc/kvguard/generated/decrypt.json",
                       "-authority", f"{tmp}/state/decryption/authority.pem", "-socket", f"{tmp}/root/run/kvguard-decrypt/control.sock"], "fw", "decrypt"))
    proxy = mine[-1]
    wait(lambda: api("GET", "/status/decryption")["running"], "the proxy", 30)
    sh(f"curl -sf --unix-socket {tmp}/run/api.sock -o {ours} http://kvguard/api/v1/decryption/authority/pem")
    conf = open(f"{tmp}/root/etc/kvguard/generated/ips-block.yaml").read().replace("/run/kvguard/ips", run).replace("/var/cache/kvguard/ips", rules)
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
        # The client is gone as soon as it has said no, so the proxy may need a moment.
        assert get(real) == ""
        learned = wait(lambda: api("GET", "/status/decryption")["learned"], "the proxy to learn that", 5)
        assert [(x["source"], x["host"]) for x in learned] == [("192.168.1.10", "site.test")], learned
        assert get(real) == "203.0.113.2"
        api("DELETE", "/status/decryption/learned")
        assert get(ours) == "203.0.113.2"

        # An authority from the configuration signs instead, without a restart, and then ours again.
        def company(c):
            c["authorities"] = [{"name": "company", "type": "own"}]
            c["decryption"]["authority"] = "company"
        commit(company)
        sh(f"curl -sf --unix-socket {tmp}/run/api.sock -o {d}/company.pem http://kvguard/api/v1/authorities/company/pem")
        wait(lambda: get(f"{d}/company.pem") == "203.0.113.2", "the chosen authority", 10)
        commit(lambda c: (c["decryption"].pop("authority"), c.pop("authorities")))
        wait(lambda: get(ours) == "203.0.113.2", "our own authority again", 10)
        api("DELETE", "/status/decryption/learned")

        # Browsers use QUIC unless it is refused.
        code = "import socket; s=socket.socket(2,2); s.settimeout(2); s.connect(('%s',443)); s.send(b'x')\ntry: s.recv(1)\nexcept ConnectionRefusedError: print('refused')\nexcept TimeoutError: print('silence')"
        udp = lambda a: sh(f'{sys.executable} -c "{code % a}"', "lan").stdout.strip()
        assert udp(seven) == "refused"

        commit(lambda c: c["decryption"].update(exceptAddresses=["me"], exceptHosts=[]))
        proxy.send_signal(signal.SIGHUP)
        assert get(real) == "203.0.113.2", "an exception for a device was ignored"

        # The app decides: one is denied, one decrypted, and the rest stays closed.
        def by_app(c):
            c["decryption"]["exceptAddresses"] = []
            c["apps"] = [{"name": "secret", "domains": ["private.test"]}, {"name": "site", "domains": ["site.test"]}]
            i = next(i for i, p in enumerate(c["policies"]) if p["name"] == "open")
            c["policies"][i:i + 1] = [{**policy, "name": "no-secret", "apps": ["secret"], "action": "deny", "ips": None, "decrypt": None},
                                      {**policy, "name": "open", "apps": ["site"]},
                                      {**policy, "name": "rest", "ips": None, "decrypt": None}]
        commit(by_app)
        proxy.send_signal(signal.SIGHUP)
        time.sleep(1)
        assert get(ours) == "203.0.113.2", "the app was not decrypted"
        assert get(ours, "/attack") == "", "an attack got through"
        assert get(real, "/attack", host="other.test") == "203.0.113.2", "another app was decrypted"
        assert get(real, host="private.test") == "", "a denied app got through"
        found = lambda: {(e.get("policy"), e.get("action"), e.get("app"), e.get("decryption")) for e in log(limit=50)}
        want = {("open", "allow", "site", "decrypted"), ("open", "block", "site", "decrypted"), ("rest", "allow", "web", None), ("no-secret", "deny", "secret", None)}
        wait(lambda: want <= found(), "the policies in the log, not " + str(found()))
        counts = {p["name"]: p["matches"] for p in api("GET", "/status/policies")}
        assert counts["no-secret"] == 1 and counts["rest"] == 1 and counts["open"] == 2, counts
        def as_before(c):
            c["apps"] = None
            c["policies"] = [p for p in c["policies"] if p["name"] not in ("no-secret", "rest")]
            next(p for p in c["policies"] if p["name"] == "open")["apps"] = None
        commit(as_before)
        commit(lambda c: c["decryption"].update(enabled=False))
        assert get(real) == "203.0.113.2" and get(real, "/attack") == "203.0.113.2"
        assert not api("GET", "/status/decryption")["running"] and not os.path.exists(f"{tmp}/root/etc/kvguard/generated/decrypt.json")
    finally:
        for p in mine: p.terminate()
        for p in mine: p.wait()
        def undo(c):
            c["policies"] = [p for p in c["policies"] if p["name"] not in ("plain", "open", "no-secret", "rest")]
            c["addresses"] = [a for a in c["addresses"] if a["name"] not in ("eight", "me")]
            c["ips"] = c["decryption"] = c["apps"] = c["domainLists"] = None
        commit(undo)
    assert "5310" not in sh("ip rule", "fw").stdout, "the proxy left its routes"


def t_decrypt_modes():
    "certificates are checked without opening connections, and those to our own servers are opened with their own certificate"
    run, rules, d = f"{tmp}/root/run/kvguard/ips", f"{tmp}/root/var/cache/kvguard/ips", tempfile.mkdtemp(dir=tmp)
    real, seven, server, server6 = f"{d}/real.pem", "198.51.100.7", "192.168.1.10", "2001:db8:2::10"
    open(d + "/visitors.rules", "w").write('alert http any any -> $HOME_NET any (msg:"TEST visitor"; flow:established,to_server; http.uri; content:"/attack"; metadata:signature_severity Major; sid:9000012; rev:1;)\n')
    ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    sh(f"openssl req -x509 {ec} -days 2 -subj /CN=real -keyout {d}/ca.key -out {real}")
    sh(f"openssl req -x509 {ec} -days 2 -subj /CN=self -addext subjectAltName=DNS:self.test -keyout {d}/self.key -out {d}/self.pem")
    for name in ("site", "ours"):
        sh(f"openssl req {ec} -subj /CN={name}.test -keyout {d}/{name}.key -out {d}/{name}.csr")
        open(d + "/ext", "w").write(f"subjectAltName=DNS:{name}.test")
        sh(f"openssl x509 -req -in {d}/{name}.csr -CA {real} -CAkey {d}/ca.key -CAcreateserial -days 2 -extfile {d}/ext -out {d}/{name}.pem")
    def web(*certs):
        return ("import http.server,socket,ssl\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(self):\n  b=self.client_address[0].replace('::ffff:','').encode()\n  self.send_response(200)\n"
                "  self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)\n def log_message(*a): pass\n"
                "class S(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6; request_queue_size=128\n"
                f"C={{}}\nfor n in {certs!r}:\n C[n+'.test']=c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('{d}/'+n+'.pem','{d}/'+n+'.key')\n"
                f"m=C['{certs[0]}.test']; m.sni_callback=lambda s,n,_: setattr(s,'context',C.get(n,m))\n"
                "s=S(('::',443),H); s.socket=m.wrap_socket(s.socket,server_side=True,do_handshake_on_connect=False); s.serve_forever()\n")
    mine = [spawn([sys.executable, "-c", web("site", "self")], "wan", "secure-web"), spawn([sys.executable, "-c", web("ours")], "lan", "own-web"),
            spawn([sys.executable, "-m", "http.server", "8097", "-d", d], "fw", "signatures")]
    wait(lambda: reaches("fw", "127.0.0.1", 8097) and reaches("fw", seven, 443) and reaches("fw", server, 443), "the web servers", 30)
    def f(c):
        c["ips"] = {"enabled": True, "sources": [{"name": "visitors", "url": "http://127.0.0.1:8097/visitors.rules"}]}
        c["decryption"] = {"enabled": True, "exceptHosts": ["except.test"]}
        c["addresses"].append({"name": "server", "type": "static", "values": [server, server6]})
        c["certificates"] = [{"name": "ours", "domains": [], "challenge": "upload", "chain": open(d + "/ours.pem").read().replace("\n", ""), "key": open(d + "/ours.key").read().replace("\n", "")}]
        c["policies"][:0] = [{"name": "to-server", "from": "outside", "to": "", "services": ["https"], "action": "continue", "sendTo": {"address": server}},
                             {"name": "checks", "from": "inside", "to": "outside", "action": "allow", "tls": "check", "log": True},
                             {"name": "visitors", "from": "outside", "to": "inside", "destinations": ["server"], "action": "allow", "tls": "own-servers", "ips": "block", "log": True}]

    def get(host, a, ns="lan", path="/", trust=f"--cacert {real}"):
        at = f"[{a}]" if ":" in a else a
        return sh(f"curl -s -m 5 {trust} --resolve {host}:443:{at} https://{host}{path}", ns, check=False).stdout
    def last(policy, **more):
        found = lambda: next((e for e in api("GET", f"/events?kind=policy&search={policy}") if all(e.get(k) == v for k, v in more.items())), None)
        return wait(found, f"a log entry of {policy} with {more}")
    try:
        # The certificate can be made and tried before any policy needs it.
        a = api("POST", "/decryption/authority")
        assert api("POST", "/decryption/authority") == a
        sh(f"curl -sf --unix-socket {tmp}/run/api.sock -o {d}/trust.pem http://kvguard/api/v1/decryption/authority/pem")
        tries = lambda name, trust: sh(f"curl -s -m 5 -o /dev/null -w '%{{http_code}}' --resolve fw.test:28012:192.168.1.1 --cacert {trust} https://{name}:28012/", "lan", check=False).stdout
        wait(lambda: tries("192.168.1.1", d + "/trust.pem") == "204", "the check of a device")
        assert tries("fw.test", d + "/trust.pem") == "204" and tries("fw.test", real) == "000"

        commit(f)
        os.makedirs(f"{tmp}/root/run/kvguard-decrypt", exist_ok=True)
        def start_proxy():
            mine.append(spawn(["env", f"SSL_CERT_FILE={real}", f"{bins}/kvguard-decrypt", "-config", f"{tmp}/root/etc/kvguard/generated/decrypt.json",
                               "-authority", f"{tmp}/state/decryption/authority.pem", "-socket", f"{tmp}/root/run/kvguard-decrypt/control.sock"], "fw", "decrypt"))
            wait(lambda: api("GET", "/status/decryption")["running"], "the proxy", 30)
            return mine[-1]
        # Without the proxy, visitors still reach the server.
        assert get("ours.test", "203.0.113.2", "wan") == "203.0.113.1", "a port forward without the proxy"
        proxy = start_proxy()
        engine = bool(sh("nft list chain inet kvguard inspect_block | grep queue", "fw", check=False).stdout)
        if engine:
            conf = open(f"{tmp}/root/etc/kvguard/generated/ips-block.yaml").read().replace("/run/kvguard/ips", run).replace("/var/cache/kvguard/ips", rules)
            open(f"{tmp}/ips-modes.yaml", "w").write(conf)
            wait(lambda: os.path.exists(rules + "/block.rules") and "9000012" in open(rules + "/block.rules").read(), "the signatures", 30)
            n = min(os.cpu_count(), 32)
            mine.append(spawn(["suricata", "-c", f"{tmp}/ips-modes.yaml", "-q", f"100:{100 + n - 1}" if n > 1 else "100", "--runmode", "workers"], "fw", "suricata-block"))
            wait(lambda: (e := api("GET", "/status/ips")["engines"]) and e[0]["running"] and e[0]["signatures"] == 1, "the engine", 90)

        # Only a look at the certificate: the client sees the real one.
        for _ in range(2):
            assert get("site.test", seven) == "203.0.113.2", "a good certificate was refused"
        assert last("checks", serverName="site.test")["decryption"] == "checked"
        for host, why in (("self.test", "not trusted"), ("wrong.test", "another name")):
            assert get(host, seven, trust="-k") == "", f"{host} got through"
            e = last("checks", serverName=host)
            assert (e["decryption"], e["action"]) == ("stopped", "deny") and why in e["decryptionReason"], e
        assert get("except.test", seven, trust="-k") == "203.0.113.2", "an exception was ignored"
        assert seen_as("lan", "203.0.113.1", 80) == "203.0.113.2"

        # Visitors see the certificate of the server, and the server sees the visitors.
        assert get("ours.test", "203.0.113.2", "wan") == "203.0.113.1", "a port forward"
        e = last("visitors", decryption="decrypted")
        assert (e["source"], e["destination"], e["destinationPort"], e["serverName"], e.get("in"), e.get("out")) == ("203.0.113.1", server, 443, "ours.test", "wan0", "lan0"), e
        assert get("ours.test", server6, "wan") == "2001:db8:1::1", "a server without a port forward"
        code = f"""
import collections, concurrent.futures, socket, ssl
c = ssl.create_default_context(cafile={real!r}); c.verify_flags &= ~ssl.VERIFY_X509_STRICT
def one(_):
    try:
        with c.wrap_socket(socket.create_connection(('203.0.113.2', 443), 20), server_hostname='ours.test') as s:
            s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n')
            out = b''
            while b := s.recv(4096): out += b
            return out.split(b'\\r\\n\\r\\n')[-1].decode()
    except Exception as e: return repr(e)
print(dict(collections.Counter(concurrent.futures.ThreadPoolExecutor(30).map(one, range(60)))))"""
        many = sh(f"{sys.executable} -c {shlex.quote(code)}", "wan", timeout=120).stdout.strip()
        assert many == "{'203.0.113.1': 60}", many
        if engine:
            assert get("ours.test", "203.0.113.2", "wan", "/attack") == "", "an attack on our own server got through"
            e = wait(lambda: api("GET", "/events?kind=ips&search=visitor"), "the alert")[0]
            assert (e["policy"], e["action"], e["source"], e["destination"], e["destinationPort"], e.get("decryption")) == ("visitors", "block", "203.0.113.1", server, 443, "decrypted"), e
        assert not any(reaches(ns, a, p, timeout=1) for ns, a in (("lan", "192.168.1.1"), ("wan", "203.0.113.2")) for p in (28008, 28009, 28012 if ns == "wan" else 28013)), "the proxy is open to everyone"

        # A server whose certificate is not here stays as it is.
        commit(lambda c: c.update(certificates=None))
        proxy.send_signal(signal.SIGHUP)
        time.sleep(1)
        assert get("ours.test", "203.0.113.2", "wan") == "203.0.113.1"
        assert "does not have the certificate" in last("visitors", decryption="passed")["decryptionReason"]
        assert api("GET", "/status/decryption")["checked"] >= 2
    finally:
        for p in mine: p.terminate()
        for p in mine: p.wait()
        def undo(c):
            c["policies"] = [p for p in c["policies"] if p["name"] not in ("to-server", "checks", "visitors")]
            c["addresses"] = [a for a in c["addresses"] if a["name"] != "server"]
            c["ips"] = c["decryption"] = c["certificates"] = None
        if any(p["name"] == "checks" for p in api("GET", "/config/running")["policies"]):
            commit(undo)


def t_antivirus():
    "malware and chosen types of files in downloads are stopped, plain and encrypted, in chosen policies only, and the log says where it came from"
    d, seven, eight = tempfile.mkdtemp(dir=tmp), "198.51.100.7", "198.51.100.8"
    # Every scanner takes this for malware. In two parts, so none takes this file for it.
    bad = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    import gzip, hashlib, io, zipfile
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f: f.writestr("eicar.com", bad)
    noise = os.urandom(5 << 20)
    program = b"MZ" + bytes(58) + b"\x40\0\0\0PE\0\0" + bytes(9000)
    os.makedirs(d + "/files")
    for name, data in {"good": b"good", "bad": bad, "bad.zip": z.getvalue(), "large": noise, "large-bad": noise + b"TEST-LARGE-MALWARE",
                       "setup.exe": b"text", "photo.jpg": program}.items():
        open(f"{d}/files/{name}", "wb").write(data)
    ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    real, ours = f"{d}/real.pem", f"{d}/ours.pem"
    sh(f"openssl req -x509 {ec} -days 2 -subj /CN=site.test -addext subjectAltName=DNS:site.test -keyout {d}/site.key -out {real}")
    web = ("import http.server,socket,ssl,sys,functools\nclass S(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6\n"
           "class H(http.server.SimpleHTTPRequestHandler): protocol_version='HTTP/1.1'\n"
           f"s=S(('::',int(sys.argv[1])),functools.partial(H,directory='{d}/files'))\n"
           f"if sys.argv[1]=='443':\n c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('{real}','{d}/site.key'); s.socket=c.wrap_socket(s.socket,server_side=True,do_handshake_on_connect=False)\ns.serve_forever()\n")
    mine = [spawn([sys.executable, "-c", web, p], "wan", f"files-{p}") for p in ("8081", "443")]
    wait(lambda: reaches("fw", seven, 8081) and reaches("fw", seven, 443), "the web servers", 30)
    def f(c):
        c["services"].append({"name": "test-web", "protocol": "tcp", "ports": ["8081"]})
        c["antivirus"] = {"enabled": True, "ports": ["http", "test-web"]}
        c["decryption"] = {"enabled": True, "ports": ["https"]}
        c["addresses"].append({"name": "eight", "type": "static", "values": [eight]})
        c["policies"][:0] = [{"name": "plain", "from": "inside", "to": "outside", "destinations": ["eight"], "action": "allow"},
                             {"name": "scan", "from": "inside", "to": "outside", "action": "allow", "tls": "open", "antivirus": "block", "webFilter": "kids", "blockFileTypes": ["setups"], "log": True}]
        c["fileTypes"] = [{"name": "setups", "members": ["windows-programs"]}]
        c["domainLists"] = [{"name": "gambling", "domains": ["casino.example"]}]
        c["webFilters"] = [{"name": "kids", "block": ["gambling"]}]
    def get(name, a=seven, tls=False, more=""):
        """The status, and what arrived."""
        at = f"[{a}]" if ":" in a else a
        where = f"--cacert {ours} --resolve site.test:443:{at} https://site.test" if tls else f"http://{at}:8081"
        path = f"{d}/got"
        if os.path.exists(path): os.remove(path)
        r = sh(f"curl -s -m 30 {more} -o {path} -w '%{{http_code}}' {where}/{name}", "lan", check=False)
        got = open(path, "rb").read() if os.path.exists(path) else b""
        return (int(r.stdout) if r.returncode == 0 else -r.returncode), got
    log = lambda: api("GET", "/events?kind=malware")
    try:
        commit(f)
        os.makedirs(f"{tmp}/root/run/kvguard-decrypt", exist_ok=True)
        # Our own signatures instead of the real ones, which are large.
        os.makedirs(f"{d}/db"); os.makedirs(f"{d}/tmp"); os.makedirs(f"{tmp}/root/run/kvguard-antivirus", exist_ok=True)
        open(f"{d}/db/test.hdb", "w").write(f"{hashlib.md5(bad).hexdigest()}:{len(bad)}:Test.Eicar\n")
        open(f"{d}/db/test.ndb", "w").write(f"Test.Large:0:*:{b'TEST-LARGE-MALWARE'.hex()}\n")
        os.chmod(d, 0o755)
        settings = f"{tmp}/root/etc/kvguard/generated"
        for name in ("clamd.conf", "decrypt.json"):
            text = open(f"{settings}/{name}").read()
            assert "/run/kvguard-antivirus/scan.sock" in text
            open(f"{d}/{name}", "w").write(text.replace("/run/kvguard-antivirus", f"{tmp}/root/run/kvguard-antivirus").replace("/var/lib/kvguard-platform/antivirus", f"{d}/db").replace("TemporaryDirectory /tmp", f"TemporaryDirectory {d}/tmp"))
        mine.append(spawn(["env", f"SSL_CERT_FILE={real}", f"{bins}/kvguard-decrypt", "-config", f"{d}/decrypt.json",
                           "-authority", f"{tmp}/state/decryption/authority.pem", "-socket", f"{tmp}/root/run/kvguard-decrypt/control.sock"], "fw", "decrypt"))
        proxy = mine[-1]
        wait(lambda: api("GET", "/status/decryption")["running"], "the proxy", 30)
        sh(f"curl -sf --unix-socket {tmp}/run/api.sock -o {ours} http://kvguard/api/v1/decryption/authority/pem")
        assert (got := get("bad")) == (200, bad), ("without the scanner, files pass", got)
        assert not (s := api("GET", "/status/antivirus"))["ready"] and s["failed"] == 1, s
        scanner = spawn(["clamd", "--config-file", f"{d}/clamd.conf"], "fw", "clamd")
        mine.append(scanner)
        wait(lambda: api("GET", "/status/antivirus")["ready"], "the scanner", 60)
        wait(lambda: get("good") == (200, b"good") and api("GET", "/status/antivirus")["scanned"], "a file that was scanned", 40)

        for tls in (False, True):
            assert get("good", tls=tls) == (200, b"good")
            assert get("large", tls=tls) == (200, noise)
            for name, what in (("bad", b"Test.Eicar"), ("bad.zip", b"Test.Eicar")):
                code, got = get(name, tls=tls)
                assert code == 403 and what in got and bad not in got, (name, code, got[:300])
            # By the name, and by the content of a file that is called something else.
            for name in ("setup.exe", "photo.jpg"):
                code, got = get(name, tls=tls)
                assert code == 403 and b"type of file" in got, (name, tls, code, got[:300])
            code, got = get("large-bad", tls=tls)
            assert code < 0 and len(got) < len(noise), (code, len(got))
            assert get("large-bad", tls=tls, more="-r 5000000-")[0] == 403, "the rest of a stopped file"
        assert get("bad", "2001:db8:1::1")[0] == 403, "IPv6"
        # The web filter of the policy still counts where the proxy takes plain connections.
        assert get("good", more="-H 'Host: www.casino.example'")[0] < 0, "a blocked website passes"
        e = wait(lambda: next(iter(api("GET", "/events?kind=policy&search=server:www.casino.example")), None), "the entry about the website")
        assert (e["policy"], e["action"]) == ("scan", "deny") and "web filter" in e["decryptionReason"], e
        assert get("bad", eight) == (200, bad), "another policy was scanned"
        assert get("photo.jpg", eight) == (200, program), "another policy blocks files"
        e = wait(lambda: next((e for e in api("GET", "/events?kind=policy&search=filetype:exe") if e.get("url") == "https://site.test/photo.jpg"), None), "the entry about the file")
        assert (e["policy"], e["action"], e["source"], e["destination"], e["fileType"]) == ("scan", "block", "192.168.1.10", seven, "exe"), e
        e = wait(lambda: next((e for e in log() if e["url"] == "https://site.test/bad"), None), "the log entry")
        assert (e["policy"], e["action"], e["source"], e["destination"], e["destinationPort"], e["signature"], e.get("in"), e.get("out")) == \
            ("scan", "block", "192.168.1.10", seven, 443, "Test.Eicar.UNOFFICIAL", "lan0", "wan0"), e
        s = api("GET", "/status/antivirus")
        assert s["found"] == s["stopped"] >= 9, s
        assert not any(reaches(ns, a, p, timeout=1) for ns, a in (("lan", "192.168.1.1"), ("wan", "203.0.113.2")) for p in (28015, 28018)), "the proxy is open to everyone"

        # The same for devices that use the proxy, also inside a tunnel.
        commit(lambda c: c.update(proxy={"enabled": True, "from": ["inside"]}))
        os.makedirs(f"{tmp}/root/run/kvguard-forward", exist_ok=True)
        mine.append(spawn([f"{bins}/kvguard-forward", "-config", f"{settings}/forward.json", "-socket", f"{tmp}/root/run/kvguard-forward/control.sock"], "fw", "forward"))
        wait(lambda: api("GET", "/status/proxy")["running"], "the proxy for devices", 30)
        for how in ("-x http://192.168.1.1:3128", "-x socks5://192.168.1.1:1080"):
            for tls in (False, True):
                where = f"--cacert {ours} --connect-to site.test:443:{seven}:443 https://site.test" if tls else f"http://{seven}:8081"
                out = lambda name: sh(f"curl -s -m 30 {how} -w ' %{{http_code}}' {where}/{name}", "lan", check=False).stdout
                assert out("good") == "good 200", (how, tls, out("good"))
                assert "Test.Eicar" in (got := out("bad")) and got.endswith(" 403"), (how, tls, got[:300])
        assert log()[0]["source"] == "192.168.1.10" and log()[0].get("policy") == "scan", log()[0]
        commit(lambda c: c.update(proxy=None))
        mine.pop().terminate()

        # Only writing it down.
        commit(lambda c: next(p for p in c["policies"] if p["name"] == "scan").update(antivirus="detect", tls=None, webFilter=None, blockFileTypes=None))
        assert get("bad.zip")[1] == z.getvalue()
        assert wait(lambda: log()[0]["action"] == "alert", "the alert")
        assert sh(f"curl -s -m 10 --cacert {real} --resolve site.test:443:{seven} https://site.test/bad", "lan").stdout.encode() == bad, "opened without tls open"
    finally:
        for p in mine: p.terminate()
        for p in mine: p.wait()
        def undo(c):
            c["policies"] = [p for p in c["policies"] if p["name"] not in ("plain", "scan")]
            c["addresses"] = [a for a in c["addresses"] if a["name"] != "eight"]
            c["services"] = [s for s in c["services"] if s["name"] != "test-web"]
            c["antivirus"] = c["decryption"] = c["webFilters"] = c["domainLists"] = None
        if any(p["name"] == "scan" for p in api("GET", "/config/running")["policies"]):
            commit(undo)
    assert not os.path.exists(f"{tmp}/root/etc/kvguard/generated/decrypt.json") and not api("GET", "/status/antivirus")["active"]


def t_reports():
    "reports count what passes and what does not, and a rule from the log works at once, also for open connections"
    if not (api("GET", "/config/running").get("reporting") or {}).get("enabled"):
        commit(lambda c: c.update(reporting={"enabled": True}))
    os.makedirs(f"{tmp}/root/run/kvguard-apps", exist_ok=True)
    sock = f"{tmp}/root/run/kvguard-apps/control.sock"
    classifier = spawn([f"{bins}/kvguard-apps", "-apps", f"{tmp}/root/etc/kvguard/generated/apps.json", "-socket", sock], "fw", "kvguard-apps")
    wait(lambda: os.path.exists(sock), "the classifier")
    time.sleep(3)  # until the firewall listens to it
    spawn([sys.executable, "-uc", """
import socketserver
class T(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(65536): self.request.sendall(b"ok" * 500)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("0.0.0.0", 7443), T).serve_forever()
"""], "wan", "sites")
    wait(lambda: reaches("fw", "203.0.113.1", 7443), "the websites")

    def visit(name):
        """Opens a website and keeps the connection."""
        code = f"""
import socket, sys
s = socket.create_connection(("198.51.100.7", 7443), 3); s.settimeout(3)
def say(b):
    try: s.sendall(b); return "ok" if s.recv(4000) else "end"
    except TimeoutError: return "silence"
    except OSError: return "reset"
print(say({client_hello(name)!r}))
for l in sys.stdin: print(say(b"more"))
"""
        p = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-uc", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        procs.append(p)
        return p, p.stdout.readline().strip()

    def more(p):
        p.stdin.write("x\n"); p.stdin.flush()
        return p.stdout.readline().strip()
    games, first = visit("play.games.example.com")
    school, other = visit("www.school.example.org")
    assert (first, other) == ("ok", "ok"), (first, other)
    seen = lambda: {e.get("site"): e for e in api("GET", "/events?kind=connection&limit=500")}
    wait(lambda: {"example.com", "example.org"} <= seen().keys(), "the websites in the log")
    e = seen()["example.com"]
    assert (e["from"], e["to"], e["direction"], e["action"], e["serverName"]) == ("inside", "outside", "out", "allow", "play.games.example.com"), e

    # Filters with and, or, not and brackets, and the order.
    def sites(search, sort="server"):
        q = urllib.parse.urlencode({"kind": "connection", "search": search, "sort": sort, "limit": 500})
        return [x["site"] for x in api("GET", f"/events?{q}")]
    assert sites("(site:example.com or site:example.org) port:7443 not user:ann") == ["example.com", "example.org"], sites("site:example.com,example.org")
    assert sites("site:example.com,example.org", "-server") == ["example.org", "example.com"]
    assert sites("site:example.com,example.org not site:example.com") == ["example.org"]

    # Something else in the draft has to wait.
    edit(lambda c: c["devices"].append({"name": "waiting", "macs": ["02:00:00:00:00:99"]}))
    r = api("POST", "/policies/from-traffic", {"action": "block", "from": "inside", "to": "outside", "device": e["device"], "site": "example.com", "apply": True})
    assert r["made"] and r["ended"] == 1, r
    assert more(games) == "reset", "an open connection goes on"
    assert more(school) == "ok", "a connection to something else ended"
    classifier.send_signal(signal.SIGHUP)  # on a real firewall, systemd does this
    time.sleep(1)
    again = visit("play.games.example.com")[1]
    assert again == "reset", f"a new connection to the blocked website: {again}"
    assert visit("www.school.example.org")[1] == "ok"
    running = api("GET", "/config/running")
    assert not any(d["name"] == "waiting" for d in running["devices"]), "the rest of the draft was committed"
    assert any(d["name"] == "waiting" for d in api("GET", "/config/draft")["config"]["devices"])

    def counted():
        lists = {l["by"]: {r["key"]: r for r in l["rows"]} for l in api("GET", "/reports/traffic?range=hour&by=site&by=device&by=policy&limit=100")["lists"]}
        return lists if lists["site"].get("example.org", {}).get("count", 0) >= 2 and lists["site"].get("example.com", {}).get("blocked") else None
    found = wait(counted, "the report", 90)
    assert found["site"]["example.com"]["blocked"] == 1 and found["site"]["example.org"]["blocked"] == 0, found
    assert found["site"]["example.org"]["receivedBytes"] > 1000 and r["policy"] in found["policy"], found

    def clean(c):
        c["policies"] = [p for p in c["policies"] if p["name"] != r["policy"]]
        c["addresses"] = [a for a in c["addresses"] if a["type"] != "device"]
        c["devices"], c["apps"], c["reporting"] = [], None, {"enabled": False}
    commit(clean)
    classifier.terminate()
    assert visit("play.games.example.com")[1] == "ok"
    # It ends within 20 seconds of the commit, and what was kept goes too.
    wait(lambda: api("GET", "/events?kind=connection") == [], "the end of the list of connections", 40)
    assert visit("play.games.example.com")[1] == "ok"
    time.sleep(1)
    assert api("GET", "/events?kind=connection") == [], "connections are kept while reporting is off"


def client_hello(name):
    """What a browser sends first to a server with this name."""
    c = ssl.create_default_context()
    c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    out = ssl.MemoryBIO()
    o = c.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        o.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def talker():
    """Starts a server that answers what it gets. Returns how to count that, and how to say something to it."""
    # Echoes what it gets, so an answer shows that data passed both ways.
    spawn([sys.executable, "-uc", """
import socketserver
class T(socketserver.BaseRequestHandler):
    def handle(self):
        while d := self.request.recv(65536): print("got", len(d)); self.request.sendall(b"ok")
class U(socketserver.BaseRequestHandler):
    def handle(self): print("got", len(self.request[0])); self.request[1].sendto(b"ok", self.client_address)
socketserver.ThreadingTCPServer.allow_reuse_address = True
import threading
threading.Thread(target=socketserver.ThreadingUDPServer(("198.51.100.8", 7071), U).serve_forever).start()
socketserver.ThreadingTCPServer(("0.0.0.0", 7070), T).serve_forever()
"""], "wan", "echo")
    got = lambda: open(f"{tmp}/echo.log").read().count("got")
    wait(lambda: reaches("fw", "203.0.113.1", 7070), "the echo server")

    def say(address, *parts, udp=False):
        code = f"""
import socket, time
s = socket.socket(socket.AF_INET, socket.{'SOCK_DGRAM' if udp else 'SOCK_STREAM'}); s.settimeout(2)
try:
    s.connect(("{address}", {7071 if udp else 7070}))
except Exception: print("no connection"); raise SystemExit
try:
    for p in {parts!r}: s.sendall(p); time.sleep(0.1)
    print(s.recv(100).decode())
except ConnectionResetError: print("reset")
except TimeoutError: print("silence")
"""
        return sh(f"{sys.executable} -c {shlex.quote(code)}", "lan").stdout.strip()
    return got, say


def t_apps():
    "policies recognize apps on any port, before any of their data gets out, and act as chosen without the classifier"
    got, say = talker()

    def f(c):
        c["apps"] = [{"name": "erp", "domains": ["erp.example.com"]}]
        c["addresses"] += [{"name": "app-seven", "type": "static", "values": ["198.51.100.7"]}, {"name": "app-eight", "type": "static", "values": ["198.51.100.8"]}]
        base = {"from": "inside", "to": "outside", "log": True}
        c["policies"][:0] = [base | {"name": "ssh-only", "destinations": ["app-seven"], "apps": ["ssh", "erp"], "action": "allow"},
                             base | {"name": "seven-rest", "destinations": ["app-seven"], "action": "deny"},
                             base | {"name": "no-video", "destinations": ["app-eight"], "apps": ["video", "stun"], "action": "deny"},
                             base | {"name": "no-social", "destinations": ["app-eight"], "apps": ["social"], "action": "reject"},
                             base | {"name": "eight-rest", "destinations": ["app-eight"], "action": "allow"}]
    seven, eight = "198.51.100.7", "198.51.100.8"
    netflix, other, reddit, erp = (client_hello(n) for n in ("www.netflix.com", "www.example.org", "www.reddit.com", "a.erp.example.com"))
    commit(f)

    # Without the classifier nothing is recognized: what needs an app stops.
    assert say(seven, b"SSH-2.0-test\r\n") == "silence"
    assert say(eight, netflix) == "ok"

    start_apps = lambda: spawn([f"{bins}/kvguard-apps", "-apps", f"{tmp}/root/etc/kvguard/generated/apps.json"], "fw", "kvguard-apps")
    p = start_apps()
    queues = lambda: sh("cat /proc/net/netfilter/nfnetlink_queue", "fw", check=False).stdout
    wait(lambda: len(queues().splitlines()) == 3, "the classifier")
    before = got()
    assert say(eight, netflix) == "silence"
    assert say(seven, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n") == "silence"
    assert say(eight, reddit) == "reset"
    assert got() == before, "data of a forbidden app got out"
    assert say(eight, netflix[:200], netflix[200:]) == "ok" and got() == before + 1, "the end of a forbidden request got out"
    assert say(eight, other) == "ok"
    assert say(eight, b"nobody knows this") == "ok"
    assert say(seven, b"SSH-2.0-test\r\n") == "ok" and say(seven, erp) == "ok"
    stun = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"123456789012"
    assert say(eight, stun, udp=True) == "silence"
    assert say(eight, b"something else", udp=True) == "ok"

    want = {("no-video", "deny", "netflix"), ("no-video", "deny", "stun"), ("no-social", "reject", "reddit"), ("eight-rest", "allow", "web"),
            ("ssh-only", "allow", "ssh"), ("ssh-only", "allow", "erp"), ("seven-rest", "deny", "web")}
    found = lambda: {(e.get("policy"), e.get("action"), e.get("app")) for e in api("GET", "/events?kind=policy&limit=200")}
    wait(lambda: want <= found(), "the apps in the log")
    assert api("GET", "/status/policies"), "no counters"

    # Once allowed, a connection takes the fast path and needs no classifier.
    s = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-uc",
        f"import socket,sys\ns=socket.create_connection(('{seven}',7070),3)\nfor l in sys.stdin:\n s.sendall(b'SSH-2.0-'+l.encode())\n print(s.recv(9).decode())"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    procs.append(s)
    def more():
        s.stdin.write("x\n"); s.stdin.flush(); return s.stdout.readline().strip()
    assert more() == "ok"
    p.kill(); p.wait()
    assert [more() for _ in range(4)] == ["ok"] * 4
    if fast:
        assert "OFFLOAD" in sh(f"conntrack -L -p tcp --dst {seven}", "fw").stdout

    # Recognize everything, without a policy that names an app.
    p = start_apps()
    wait(lambda: len(queues().splitlines()) == 3, "the classifier")
    def g(c):
        c["policies"] = [x for x in c["policies"] if not x.get("apps")]
        c["system"]["identifyApps"] = True
    commit(g)
    assert say(eight, netflix) == "ok"
    wait(lambda: ("eight-rest", "allow", "netflix") in found(), "the app of a plain policy")
    def h(c):
        c["policies"] = [x for x in c["policies"] if x["name"] not in ("seven-rest", "eight-rest")]
        c["addresses"] = [x for x in c["addresses"] if not x["name"].startswith("app-")]
        c["apps"] = None; c["system"].pop("identifyApps")
    commit(h)
    p.terminate()
    assert say(eight, netflix) == "ok"


def t_proxy():
    "the proxy serves web, SOCKS and FTP clients under the same policies as without it, for chosen zones only"
    before = api("GET", "/config/running")
    d, seven, eight, six = tempfile.mkdtemp(dir=tmp), "198.51.100.7", "198.51.100.8", "2001:db8:1::1"
    web = ("import http.server,socket\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(self):\n  b=(self.client_address[0].replace('::ffff:','')+' '+self.headers['Host']+' '+self.path).encode()\n"
           "  self.send_response(200); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)\n def log_message(*a): pass\n"
           "class S(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6; request_queue_size=128\nS(('::',8081),H).serve_forever()\n")
    ftp = ("import socket,socketserver\nclass H(socketserver.StreamRequestHandler):\n def handle(self):\n  say=lambda t: self.wfile.write(t.encode()+b'\\r\\n')\n  say('220 hi'); me=self.client_address[0]; l=None\n"
           "  for x in self.rfile:\n   v,_,a=x.decode().strip().partition(' ')\n   if v=='USER': say('331 x')\n   elif v=='PASS': say('230 in')\n"
           "   elif v=='EPSV': l=socket.create_server(('::',0),family=socket.AF_INET6,dualstack_ipv6=True); l.settimeout(5); say('229 x (|||%d|)'%l.getsockname()[1])\n"
           "   elif v in('RETR','STOR','LIST','NLST'):\n    say('150 go')\n    try: c,_=l.accept()\n    except OSError: say('425 none'); continue\n"
           "    if v=='STOR':\n     n=0\n     while b:=c.recv(65536): n+=len(b)\n     print('stored',n,flush=True)\n    else: c.sendall(('file '+a+' for '+me.replace('::ffff:','')).encode()*(20000 if a=='big' else 1))\n    c.close(); say('226 done')\n"
           "   elif v=='QUIT': say('221 bye'); return\n   else: say('200 ok')\n"
           "class S(socketserver.ThreadingTCPServer): address_family=socket.AF_INET6; allow_reuse_address=True; daemon_threads=True\nS(('::',21),H).serve_forever()\n")
    mine = [spawn([sys.executable, "-c", web], "wan", "proxied-web"), spawn([sys.executable, "-c", web], "guest", "proxied-guest"), spawn([sys.executable, "-c", ftp], "wan", "proxied-ftp")]
    wait(lambda: reaches("fw", seven, 8081) and reaches("fw", seven, 21), "the servers", 30)
    def f(c):
        c["reporting"] = {"enabled": True}  # puts people and zones in the log
        c["proxy"] = {"enabled": True, "from": ["inside"], "announce": True, "blockSites": ["refused"], "blockFiles": ["exe"], "tag": "proxied"}
        c["tags"] = (c.get("tags") or []) + [{"name": "proxied", "number": 77}]
        c["dns"]["hosts"] += [{"name": "web.test", "address": seven}, {"name": "bad.test", "address": seven}, {"name": "eight.test", "address": eight}, {"name": "casino.test", "address": seven}]
        c["dns"]["hosts"] += [{"name": n + ".test", "address": seven} for n in ("news", "game", "chat")]
        c["apps"] = [{"name": n, "domains": [n + ".test"]} for n in ("game", "chat")]
        c["addresses"] += [{"name": "p-eight", "type": "static", "values": [eight]}]
        c["webFilters"] = [{"name": "kids", "block": ["casino.test"]}, {"name": "everybody", "block": ["papers"]}]
        c["domainLists"] = [{"name": "refused", "domains": ["bad.test"]}, {"name": "papers", "domains": ["news.test"]}]
        c["policies"][:0] = [{"name": "p-no-eight", "from": "inside", "to": "outside", "destinations": ["p-eight"], "action": "deny", "log": True},
                             {"name": "p-no-chat", "from": "inside", "to": "outside", "apps": ["chat"], "action": "deny", "log": True},
                             {"name": "p-web", "from": "inside", "to": "outside", "action": "allow", "webFilter": "kids", "log": True}]
    def curl(url, proxy="http://192.168.1.1:3128", ns="lan", more=""):
        r = sh(f"curl -s -m 10 -x {proxy} {more} -w ' %{{http_code}}' '{url}'", ns, check=False)
        return r.stdout.strip() if r.returncode == 0 else f"curl {r.returncode} {r.stdout}".strip()
    log = lambda q: api("GET", "/events?kind=policy&limit=300&search=" + q)
    gen = f"{tmp}/root/etc/kvguard/generated"
    def proxy():
        os.makedirs(f"{tmp}/root/run/kvguard-forward", exist_ok=True)
        p = spawn([f"{bins}/kvguard-forward", "-config", f"{gen}/forward.json", "-socket", f"{tmp}/root/run/kvguard-forward/control.sock"], "fw", "forward")
        mine.append(p)
        wait(lambda: api("GET", "/status/proxy")["running"], "the proxy", 30)
        return p
    try:
        commit(f)
        p = proxy()
        mine.append(spawn(["dnsmasq", "-k", "-C", "/dev/null", "-R", "-h", "--log-queries", "--log-facility=-", "--address=/web.test/bad.test/casino.test/news.test/game.test/chat.test/" + seven, f"--address=/eight.test/{eight}"], "fw", "proxied-names"))
        mine.append(spawn([f"{bins}/kvguard-apps", "-apps", f"{gen}/apps.json", "-web-filters", f"{gen}/web-filters.json", "-lists", d, "-socket", f"{tmp}/root/run/kvguard-apps/control.sock"], "fw", "kvguard-apps"))
        wait(lambda: len(sh("cat /proc/net/netfilter/nfnetlink_queue", "fw").stdout.splitlines()) == 3, "the classifier")

        # Every protocol, by address and by name, as the device and not as the firewall.
        got = curl(f"http://{seven}:8081/a")
        assert got == f"203.0.113.2 {seven}:8081 /a 200", got
        for how, more in [("http://192.168.1.1:3128", ""), ("http://192.168.1.1:3128", "-p"), ("socks5h://192.168.1.1:1080", ""), ("socks4a://192.168.1.1:1080", "")]:
            got = curl("http://web.test:8081/b", how, more=more)
            assert got == "203.0.113.2 web.test:8081 /b 200", (how, more, got)
        assert curl(f"http://{seven}:8081/c", "socks5://192.168.1.1:1080").endswith("/c 200")
        got = curl(f"http://[{six}]:8081/d", "http://[2001:db8:2::1]:3128")
        assert got.startswith("2001:db8:2::10 "), got
        got = curl(f"http://[{six}]:8081/d")
        assert got.startswith("2001:db8:2::10 "), f"from IPv4 to IPv6: {got}"
        e = wait(lambda: next((e for e in log("policy:p-web") if e.get("destination") == seven and e.get("destinationPort") == 8081), None), "the log entry")
        assert (e["source"], e["action"], e["in"], e["out"]) == ("192.168.1.10", "allow", "lan0", "wan0"), e
        assert "192.168.1.10" in open(f"{tmp}/proxied-names.log").read(), "names are not asked for the device"
        assert any(int(m) & 0xfff == 77 for m in re.findall(r"mark=(\d+)", sh(f"conntrack -L -p tcp --dst {seven}", "fw").stdout)), "no tag"
        # Many at once, next to direct ones.
        r = sh("sh -c 'for i in $(seq 60); do curl -s -m 20 -x http://192.168.1.1:3128 http://198.51.100.7:8081/$i & curl -s -m 20 http://198.51.100.7:8081/$i & done | grep -o 203.0.113.2 | wc -l'", "lan", timeout=60).stdout.strip()
        assert r == "120", f"{r} of 120 answers"

        # The same policies, web filters and users as without the proxy.
        for how in ("http://192.168.1.1:3128", "socks5h://192.168.1.1:1080"):
            assert "203.0.113.2" not in curl("http://eight.test:8081/", how), "a policy does not count"
            assert "203.0.113.2" not in curl("http://casino.test:8081/", how), "a web filter does not count"
            assert "203.0.113.2" not in curl("http://chat.test:8081/", how), "an app in a policy does not count"
            assert "203.0.113.2" in curl("http://news.test:8081/", how) and "203.0.113.2" in curl("http://game.test:8081/", how), how
        wait(lambda: log("policy:p-no-chat"), "the refused app in the log")
        wait(lambda: log("policy:p-no-eight"), "the refusal in the log")
        assert curl("http://bad.test:8081/").endswith(" 403") and curl("http://web.test:8081/x.exe").endswith(" 403")
        wait(lambda: api("GET", "/events?kind=system&search=bad.test"), "the refusal of the proxy in the log")
        # The same objects for everybody who uses the proxy.
        commit(lambda c: c["proxy"].update(webFilter="everybody", blockApps=["game"], blockFileTypes=["archives"]))
        p.send_signal(signal.SIGHUP)
        wait(lambda: curl("http://news.test:8081/").endswith(" 403"), "the web filter of the proxy")
        assert curl("http://game.test:8081/").endswith(" 403") and curl("http://web.test:8081/a.zip").endswith(" 403") and curl("http://web.test:8081/a.txt").endswith(" 200")
        for host, ok in (("news", False), ("game", False), ("web", True)):
            # By name, and by address with the name only in the request.
            for how in ("socks5h://192.168.1.1:1080", "socks5://192.168.1.1:1080 --resolve " + f"{host}.test:8081:{seven}", "http://192.168.1.1:3128 -p"):
                assert ("203.0.113.2" in curl(f"http://{host}.test:8081/", how)) == ok, (host, how)
        for what in ("everybody", "game", "zip"):
            wait(lambda: api("GET", "/events?kind=system&search=" + what), f"{what} in the log of the proxy")
        assert sh("curl -s -m 5 http://192.168.1.1:3128/wpad.dat", "lan").stdout.count("PROXY 192.168.1.1:3128") == 1

        # FTP, with files both ways.
        use = ("import ftplib,io,sys\nf=ftplib.FTP(); f.connect('192.168.1.1',2121,10); f.login('me@%s','x')\n"
               "def get(n):\n o=[]; f.retrbinary('RETR '+n,o.append); return b''.join(o)\n" % seven)
        ask = lambda code: sh(f"{sys.executable} -c " + shlex.quote(use + code), "lan", check=False, timeout=60)
        r = ask("print(get('a.txt').decode(), len(get('big')))\nf.storbinary('STOR up',io.BytesIO(b'y'*300000))\nf.set_pasv(False); print(get('b.txt').decode())\ntry: get('c.exe')\nexcept ftplib.error_perm: print('no')\nf.set_pasv(True)\ntry: get('d.zip')\nexcept ftplib.error_perm: print('no')")
        assert r.stdout == f"file a.txt for 203.0.113.2 {20000 * len('file big for 203.0.113.2')}\nfile b.txt for 203.0.113.2\nno\nno\n", r.stdout + r.stderr
        assert "stored 300000" in open(f"{tmp}/proxied-ftp.log").read()
        got = curl(f"ftp://{seven}/x.txt")
        assert got == "file x.txt for 203.0.113.2 200", got

        # Nobody else can use it, and it opens no way to the firewall or into other zones.
        assert not reaches("wan", "203.0.113.2", 3128) and not reaches("guest", "192.168.20.1", 3128) and not reaches("wan", "203.0.113.2", 28020) and not reaches("lan", "192.168.1.1", 28020)
        for to in ("127.0.0.1:443", "127.0.0.1:4443", "[::1]:4443", "198.19.0.1", "localhost", "169.254.1.1"):
            assert not curl(f"http://{to}/").endswith(" 200"), to
        assert "curl" in curl("http://192.168.20.10:8081/", "socks5://192.168.1.1:1080"), "a way into the guest zone"
        def both(c):
            c["proxy"]["from"] = ["inside", "guest"]
        commit(both)
        p.terminate(); p.wait(10)
        p = proxy()
        got = curl(f"http://{seven}/", "socks5://192.168.20.1:1080", "guest", "--http0.9")
        assert "203.0.113.2" in got, got
        for to in (f"{seven}:8081", "192.168.1.10:80", "192.168.1.1:443", "192.168.1.1:4443", "192.168.20.1:4443"):
            got = curl(f"http://{to}/", "socks5://192.168.20.1:1080", "guest", "--http0.9")
            assert got.startswith("curl"), f"a guest got to {to}: {got}"
        assert curl("http://web.test:8081/").endswith(" 200"), "the first zone does not work any more"

        # A device with a user, and then people who sign in.
        mac = json.loads(sh("ip -j link show trunk", "lan").stdout)[0]["address"]
        def people(c):
            c["users"] += [{"name": "kid"}, {"name": "ann", "password": "correct horse battery"}]
            c["devices"].append({"name": "tablet", "user": "kid", "macs": [mac]})
            c["policies"].insert(0, {"name": "p-bedtime", "from": "inside", "to": "outside", "users": ["kid"], "action": "deny", "log": True})
        commit(people)
        assert "203.0.113.2" not in curl("http://web.test:8081/"), "the device is not known by its hardware address"
        def signin(c):
            c["proxy"]["signIn"] = True
            c["devices"] = [x for x in c["devices"] if x["name"] != "tablet"]
            c["policies"][0] = {"name": "p-ann", "from": "inside", "to": "outside", "users": ["ann"], "action": "allow", "log": True}
            c["policies"].insert(1, {"name": "p-rest", "from": "inside", "to": "outside", "action": "deny"})
        commit(signin)
        p.send_signal(signal.SIGHUP)
        wait(lambda: curl("http://web.test:8081/").endswith(" 407"), "the question for a password")
        assert curl("http://web.test:8081/", more="-U ann:wrong").endswith(" 407")
        assert "curl" in curl("http://web.test:8081/", "socks5h://192.168.1.1:1080")
        got = curl("http://web.test:8081/", more="-U 'ann:correct horse battery'")
        assert got.startswith("203.0.113.2"), got
        assert curl("http://web.test:8081/", "socks5h://192.168.1.1:1080", more="-U 'ann:correct horse battery'").startswith("203.0.113.2")
        # The names in the log follow within 20 seconds.
        try:
            wait(lambda: curl("http://web.test:8081/", more="-H 'Connection: close' -U 'ann:correct horse battery'") and any(e.get("user") == "ann" and e.get("in") == "lan0" and e.get("from") == "inside" for e in log("policy:p-ann")), "the entry of the person", 60)
        except RuntimeError as e:
            raise RuntimeError(f"{e}: {log('policy:p-ann')[:4]} {api('GET', '/status/proxy')}")
        s = api("GET", "/status/proxy")
        assert s["running"] and s["refused"] == 0 and any(x.get("user") == "ann" and x["address"] == "192.168.1.10" for x in s["clients"]), s

        # A zone with a new name keeps its proxy. The service manager starts it again at once.
        commit(lambda c: next(z for z in c["zones"] if z["name"] == "inside").update(name="home"))
        assert api("GET", "/config/running")["proxy"]["from"] == ["home", "guest"], "the proxy lost its zone"
        p.send_signal(signal.SIGHUP)
        p.wait(10)
        p = proxy()
        got = curl("http://web.test:8081/", more="-U 'ann:correct horse battery'")
        assert got.startswith("203.0.113.2"), f"after the new name of the zone: {got}"

        # Who loses the account loses open connections as well.
        echo()
        long = spawn([sys.executable, "-c", "import socket,time\ns=socket.create_connection(('192.168.1.1',1080),5); s.settimeout(5)\n"
                      "s.sendall(b'\\5\\1\\2'); s.recv(2); s.sendall(b'\\1\\3ann\\x15correct horse battery'); s.recv(2)\n"
                      "s.sendall(b'\\5\\1\\0\\1'+socket.inet_aton('198.51.100.7')+(5001).to_bytes(2,'big')); assert s.recv(10)[1]==0\n"
                      "while 1: s.sendall(b'x'); assert s.recv(9); time.sleep(0.3)"], "lan", "proxied-long")
        time.sleep(6)
        assert long.poll() is None, "a long connection ended"
        commit(lambda c: next(u for u in c["users"] if u["name"] == "ann").update(disabled=True))
        wait(lambda: long.poll() is not None, "the connection of a disabled user to end", 30)

        # Off, nothing is left.
        commit(lambda c: c["proxy"].update(enabled=False))
        p.terminate(); p.wait(10)
        assert not os.path.exists(f"{gen}/forward.json")
        left = sh("nft list ruleset", "fw").stdout + sh("ip rule", "fw").stdout + sh("ip -6 rule", "fw").stdout + sh("ip link", "fw").stdout
        assert "proxy-" not in left and "proxy_" not in left and "5313" not in left, "something is left"
    finally:
        for x in mine: x.kill()
        def back(c): c.clear(); c.update(before)
        commit(back)


def t_web_filter():
    "web filters block websites by kind and by name, or all but a few, before any of their data gets out, and the log says why"
    before = api("GET", "/config/running")
    got, say = talker()
    d = tempfile.mkdtemp(dir=tmp)
    open(d + "/social.txt", "w").write("# made up\nfriends.example\nchat.example\n")
    lists = spawn([sys.executable, "-m", "http.server", "8096", "-b", "127.0.0.1", "-d", d], "fw", "website-lists")
    wait(lambda: reaches("fw", "127.0.0.1", 8096), "the lists")
    gen, cache = f"{tmp}/root/etc/kvguard/generated", f"{tmp}/root/var/cache/kvguard/websites"
    seven, eight = "198.51.100.7", "198.51.100.8"
    def f(c):
        c["addresses"] += [{"name": "learning", "type": "static", "values": [seven]}, {"name": "leisure", "type": "static", "values": [eight]}]
        c["webFilters"] = [{"name": "school", "onlyAllowed": True, "allow": ["school.example"], "unnamed": "block"},
                           {"name": "kids", "categories": ["social"], "block": ["casino.example"], "allow": ["class.friends.example"]}]
        base = {"from": "inside", "to": "outside", "action": "allow", "log": True}
        c["policies"][:0] = [base | {"name": "watch", "action": "continue"},
                             base | {"name": "learn", "destinations": ["learning"], "webFilter": "school"},
                             base | {"name": "shell", "destinations": ["leisure"], "apps": ["ssh"]},
                             base | {"name": "after", "action": "continue"},
                             base | {"name": "relax", "destinations": ["leisure"], "webFilter": "kids"}]
    commit(f)
    classifier = None
    try:
        # Without the classifier nobody knows the website.
        answer = say(seven, client_hello("www.school.example"))
        assert answer in ("reset", "no connection"), answer
        assert say(eight, client_hello("www.friends.example")) == "ok"
        os.makedirs(f"{tmp}/root/run/kvguard-apps", exist_ok=True)
        classifier = spawn([f"{bins}/kvguard-apps", "-apps", f"{gen}/apps.json", "-web-filters", f"{gen}/web-filters.json", "-lists", cache, "-socket", f"{tmp}/root/run/kvguard-apps/control.sock"], "fw", "kvguard-apps")
        wait(lambda: len(sh("cat /proc/net/netfilter/nfnetlink_queue", "fw").stdout.splitlines()) == 3, "the classifier")
        wait(lambda: say(eight, client_hello("www.friends.example")) == "reset", "the list of the category", 30)
        n = got()
        plain = lambda host: f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
        for a, what, blocked in [(eight, client_hello("chat.example"), True), (eight, plain("chat.example"), True), (eight, client_hello("a.casino.example"), True),
                                 (eight, client_hello("class.friends.example"), False), (eight, client_hello("www.example.org"), False), (eight, b"nobody knows this", False),
                                 (seven, client_hello("www.school.example"), False), (seven, client_hello("www.example.org"), True),
                                 (seven, b"SSH-2.0-x\r\n", True)]:
            answer = say(a, what)
            assert answer == ("reset" if blocked else "ok"), (a, what[:40], answer)
            n += not blocked
            assert got() == n, f"data to a blocked website got out: {what[:40]}"
        big = client_hello("chat.example")
        assert say(eight, big[:150], big[150:]) == "ok" and got() == n + 1, "the end of a request to a blocked website got out"
        stun = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"123456789012"
        assert say(eight, stun, udp=True) == "ok"

        log = lambda q: api("GET", "/events?kind=policy&limit=300&search=" + q)
        def why(host, filter, reason):
            e = wait(lambda: next(iter(log(f"server:{host}%20webfilter:{filter}")), None), f"the entry about {host}")
            assert (e["action"], e["category"]) == ("deny", reason), e
            return e
        assert why("www.friends.example", "kids", "Social networks")["policy"] == "relax"
        e = why("a.casino.example", "kids", "on the list of blocked websites")
        for name in ("watch", "after"):  # above and below a policy that waits for the app
            same = [x["policy"] for x in log("policy:" + name) if x["sourcePort"] == e["sourcePort"]]
            assert same == [name], f"the policy {name} wrote {len(same)} entries"
        e = why("www.example.org", "school", "not on the list of allowed websites")
        same = [x["policy"] for x in log("policy:watch") if x["sourcePort"] == e["sourcePort"]]
        assert same == ["watch"], f"the policy above wrote {len(same)} entries"

        # The list changes, and the test on the page says the same.
        check = lambda s: {f["name"]: f["blocked"] for f in api("GET", "/web-filter/check?site=" + s)["filters"]}
        assert check("www.friends.example") == {"school": True, "kids": True} and check("school.example") == {"school": False, "kids": False}
        social = next(c for c in api("GET", "/web-filter/categories")["categories"] if c["name"] == "social")
        assert social["domains"] == 2 and social["used"] and "error" not in social, social
        commit(lambda c: c["webFilters"][1].update(block=["example.org"]))
        classifier.send_signal(signal.SIGHUP)  # on a real firewall, systemd does this
        wait(lambda: say(eight, client_hello("www.example.org")) == "reset", "the changed filter")
        assert say(eight, client_hello("a.casino.example")) == "ok"
    finally:
        def back(c): c.clear(); c.update(before)
        commit(back)
        for p in (classifier, lists):
            if p: p.terminate()


def t_fast():
    "allowed connections move to the fast path, also from a VLAN"
    for ns, port in (("lan", 5201), ("guest", 80)):
        if port == 80:
            commit(lambda c: next(p for p in c["policies"] if p["name"] == "guest-web").update(services=[]))
        offloaded(ns, "203.0.113.1")


def generated(name):
    return open(f"{tmp}/root/etc/kvguard/generated/{name}").read()


def speed_mbit(client, *more):
    spawn(["iperf3", "-s", "-1", "-p", "5201"], "wan", "iperf-server")
    wait(lambda: ":5201" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
    r = json.loads(sh(f"iperf3 -c 203.0.113.1 -t 4 -O 1 -J {' '.join(more)}", client, timeout=60).stdout)
    return r["end"]["sum_received"]["bits_per_second"] / 1e6


def t_shaping():
    "shaping holds both directions at the set speed, and lets go again"
    commit(lambda c: c.update(shaping=[{"interface": "wan0", "downloadMbit": 30, "uploadMbit": 10}]))
    wait(lambda: "cake" in sh("tc qdisc show dev wan0", "fw").stdout, "the shaper")
    time.sleep(1)
    up, down = speed_mbit("lan"), speed_mbit("lan", "-R")
    assert 7 < up < 10.5 and 22 < down < 31, f"up {up:.1f}, down {down:.1f} Mbit/s"
    commit(lambda c: c.update(shaping=[]))
    wait(lambda: "cake" not in sh("tc qdisc show dev wan0", "fw").stdout and "shp-" not in sh("ip link", "fw").stdout, "the end of shaping")
    assert speed_mbit("lan") > 35, "still slow"


def t_limits():
    "each device keeps to its own speed limit, in both directions, off the fast path"
    # Limits from before become bandwidths and policies.
    keep = {k: v for k, v in api("GET", "/config/draft")["config"].items() if k in ("policies", "bandwidths", "addresses", "devices")}
    sh("ip addr add 192.168.1.11/24 dev trunk", "lan")
    try:
        mac = json.loads(sh("ip -j link show trunk", "lan").stdout)[0]["address"]
        def f(c):
            c["devices"] = [{"name": "tablet", "macs": [mac]}]
            c["deviceLimits"] = [{"name": "kids", "devices": ["tablet"], "with": ["outside"], "downloadMbit": 30, "uploadMbit": 10}]
        commit(f)
        up, down = speed_mbit("lan"), speed_mbit("lan", "-R")
        assert 7 < up < 11 and 21 < down < 32, f"up {up:.1f}, down {down:.1f} Mbit/s"
        # With a limit on the zone each address has its own share.
        def g(c):
            c.update(policies=keep["policies"] + [{"name": "guest-in", "from": "guest", "to": "inside", "action": "allow"}], bandwidths=[])
            c["deviceLimits"] = [{"name": "all", "zones": ["inside"], "downloadMbit": 30, "uploadMbit": 10}]
        commit(g)
        got = []
        for port in (5202, 5203):
            spawn(["iperf3", "-s", "-1", "-p", str(port)], "wan", f"iperf-{port}")
            wait(lambda: f":{port}" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
        def run(a, port):
            r = json.loads(sh(f"iperf3 -c 203.0.113.1 -B {a} -p {port} -t 4 -O 1 -R -J", "lan", timeout=60).stdout)
            got.append(r["end"]["sum_received"]["bits_per_second"] / 1e6)
        ts = [threading.Thread(target=run, args=x) for x in (("192.168.1.10", 5202), ("192.168.1.11", 5203))]
        for t in ts: t.start()
        for t in ts: t.join()
        assert len(got) == 2 and all(20 < x < 32 for x in got), got
        # It is the speed of the device, also when others open the connection.
        spawn(["iperf3", "-s", "-p", "5205"], "lan", "iperf-5205")
        wait(lambda: ":5205" in sh("ss -ltn", "lan").stdout, "iperf3", 30)
        def into(*more):
            r = json.loads(sh(f"iperf3 -c 192.168.1.10 -p 5205 -t 4 -O 1 -J {' '.join(more)}", "guest", timeout=60).stdout)
            return r["end"]["sum_received"]["bits_per_second"] / 1e6
        down, up = into(), into("-R")
        assert 7 < up < 11 and 20 < down < 32, f"from the guests: up {up:.1f}, down {down:.1f} Mbit/s"
    finally:
        commit(lambda c: c.update({"bandwidths": [], "devices": [], **keep}))
        sh("ip addr del 192.168.1.11/24 dev trunk", "lan")
    assert speed_mbit("lan") > 50, "still slow"


def streams(*what, seconds=5):
    """Runs iperf3 on several ports at the same time. Each is a port with more options. Returns Mbit/s."""
    got = {}
    def run(port, more):
        r = json.loads(sh(f"iperf3 -c 203.0.113.1 -p {port} -t {seconds} -O 1 -J {more}", "lan", timeout=60).stdout)
        got[port] = r["end"]["sum_received"]["bits_per_second"] / 1e6
    ts = []
    for port, more in what:
        spawn(["iperf3", "-s", "-1", "-p", str(port)], "wan", f"iperf-{port}")
        wait(lambda: f":{port}" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
        ts.append(threading.Thread(target=run, args=(port, more)))
    for t in ts: t.start()
    for t in ts: t.join()
    assert len(got) == len(what), got
    return [got[port] for port, _ in what]


def t_bandwidth():
    "policies give traffic a speed limit by its priority mark, per device and by app, also to open connections"
    keep = json.loads(json.dumps(api("GET", "/config/running")))
    sh("ip addr add 192.168.1.11/24 dev trunk", "lan")
    base = {"from": "inside", "to": "outside", "action": "continue"}
    def use(bandwidth, *policies, **more):
        def f(c):
            c["bandwidths"] = [{"name": "spare", "uploadMbit": 1}, {"name": "news"} | bandwidth]
            c["policies"] = [base | {"bandwidth": "news"} | p for p in policies] + keep["policies"]
            c.update(more)
        commit(f)
    try:
        # What a download program marks with cs1 is limited, the rest is not.
        use({"downloadMbit": 30, "uploadMbit": 10}, {"name": "marked", "dscp": ["cs1"]})
        up, down, free = speed_mbit("lan", "-S 0x20"), speed_mbit("lan", "-R -S 0x20"), speed_mbit("lan", "-R")
        assert 7 < up < 11 and 21 < down < 32 and free > 50, f"up {up:.1f}, down {down:.1f}, without the mark {free:.1f} Mbit/s"
        s = next(b for b in api("GET", "/status/bandwidths") if b["name"] == "news")
        assert s["downloadBytes"] > 5e6 and s["uploadBytes"] > 2e6 and s["droppedPackets"] > 0, s
        t = lambda **q: api("POST", "/tools/policy-test", {"source": "192.168.1.10", "destination": "203.0.113.1", "protocol": "tcp", "port": 80} | q).get("bandwidth")
        assert t(dscp="cs1") == "news" and t() is None

        # Two connections share the speed, or two devices have it each.
        two = ((5202, "-R -B 192.168.1.10"), (5203, "-R -B 192.168.1.11"))
        use({"downloadMbit": 30}, {"name": "all"})
        got = streams(*two)
        assert 20 < sum(got) < 34, f"together {got}"
        use({"downloadMbit": 30, "share": "each"}, {"name": "all"})
        got = streams(*two)
        assert all(20 < x < 33 for x in got), f"each {got}"

        # A limit that comes, and one that goes, reach a connection that is open.
        use({"downloadMbit": 30}, {"name": "all", "disabled": True})
        spawn(["iperf3", "-s", "-1", "-p", "5204"], "wan", "iperf-5204")
        wait(lambda: ":5204" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
        p = subprocess.Popen(["ip", "netns", "exec", "lan", "iperf3", "-c", "203.0.113.1", "-p", "5204", "-R", "-t", "120"], stdout=subprocess.DEVNULL)
        procs.append(p)
        def rate():
            """What arrives now, in Mbit/s."""
            seen = lambda: (time.time(), json.loads(sh("ip -s -j link show trunk", "lan").stdout)[0]["stats64"]["rx"]["bytes"])
            (t, n), _, (u, m) = seen(), time.sleep(2), seen()
            return (m - n) * 8e-6 / (u - t)
        wait(lambda: rate() > 50, "a fast connection", 20)
        use({"downloadMbit": 30}, {"name": "all"})
        wait(lambda: 15 < rate() < 34, "the limit on the open connection", 30)
        assert [c.get("bandwidth") for c in api("GET", "/status/connections?port=5204")["connections"] if c["receivedBytes"] > 1e6] == ["news"]
        use({"downloadMbit": 30}, {"name": "all", "disabled": True})
        wait(lambda: rate() > 50, "the end of the limit", 30)
        assert p.poll() is None, "the connection ended"
        p.kill(); p.wait()

        # An app, by a policy that leaves the decision to others.
        spawn([sys.executable, "-uc", "import socketserver\nclass T(socketserver.BaseRequestHandler):\n def handle(self):\n  while self.request.recv(65536): self.request.sendall(b'ok')\nsocketserver.ThreadingTCPServer.allow_reuse_address = True\nsocketserver.ThreadingTCPServer(('0.0.0.0', 7072), T).serve_forever()"], "wan", "echo2")
        use({"downloadMbit": 30}, {"name": "rest", "bandwidth": "spare", "sources": ["nobody"]}, {"name": "video", "apps": ["netflix"]}, addresses=keep["addresses"] + [{"name": "nobody", "type": "static", "values": ["192.0.2.99"]}])
        a = spawn([f"{bins}/kvguard-apps", "-apps", f"{tmp}/root/etc/kvguard/generated/apps.json"], "fw", "kvguard-apps")
        wait(lambda: len(sh("cat /proc/net/netfilter/nfnetlink_queue", "fw", check=False).stdout.splitlines()) == 3, "the classifier")
        for name, want in (("www.netflix.com", "news"), ("www.example.org", None)):
            code = f"import socket,time\ns=socket.create_connection(('203.0.113.1',7072),3); s.settimeout(3); s.sendall({client_hello(name)!r}); print(s.recv(9).decode(), flush=True); time.sleep(30)"
            p = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-uc", code], stdout=subprocess.PIPE, text=True)
            procs.append(p)
            assert p.stdout.readline().strip() == "ok", name
            got = [c.get("bandwidth") for c in api("GET", "/status/connections?port=7072")["connections"] if c.get("state") in (None, "ESTABLISHED")]
            assert got == [want], f"{name}: {got}"
            p.kill(); p.wait()
            sh("conntrack -D -p tcp --dport 7072", "fw", check=False)
        a.terminate(); a.wait()
    finally:
        commit(lambda c: c.update(bandwidths=[], policies=keep["policies"], addresses=keep["addresses"]))
        sh("ip addr del 192.168.1.11/24 dev trunk", "lan")
    if fast:
        offloaded("lan", "203.0.113.1")


def t_bandwidth_priority():
    "on a full line, traffic with a high priority goes before the rest, in both directions"
    keep = json.loads(json.dumps(api("GET", "/config/running")))
    def f(c):
        c["shaping"] = [{"interface": "wan0", "downloadMbit": 20, "uploadMbit": 20}]
        c["bandwidths"] = [{"name": "bulk", "priority": "low"}, {"name": "calls", "priority": "highest"}]
        c["services"] = keep["services"] + [{"name": "port-low", "protocol": "tcp", "ports": ["5205"]}]
        c["policies"] = [{"name": "low", "from": "inside", "to": "outside", "action": "continue", "services": ["port-low"], "bandwidth": "bulk"}] + keep["policies"]
    commit(f)
    try:
        wait(lambda: "cake" in sh("tc qdisc show dev wan0", "fw").stdout, "the shaper")
        for more in ("", "-R"):
            low, rest = streams((5205, more), (5206, more))
            assert rest > 3 * low and 14 < low + rest < 21, f"{more or 'up'}: low {low:.1f}, the rest {rest:.1f} Mbit/s"
    finally:
        commit(lambda c: c.update(shaping=[], bandwidths=[], services=keep["services"], policies=keep["policies"]))


def nut(ns, state):
    """Runs the UPS server from the generated files, with a UPS that is a file."""
    d = f"{tmp}/nut"
    if not os.path.exists(d):
        shutil.copytree(f"{tmp}/root/etc/kvguard/generated", d)
        conf = open(f"{d}/ups.conf").read()
        assert '"usbhid-ups"' in conf, conf
        open(f"{d}/ups.conf", "w").write(conf.replace("usbhid-ups", "dummy-ups").replace('"auto"', f'"{d}/ups.seq"'))
    open(f"{d}/new", "w").write("".join(f"{k}: {v}\n" for k, v in state.items()) + "TIMER 1\n")
    os.rename(f"{d}/new", f"{d}/ups.seq")
    os.environ.update(NUT_CONFPATH=d, NUT_STATEPATH=d, NUT_ALTPIDPATH=d)
    return [spawn(["/lib/nut/dummy-ups", "-a", "ups", "-F", "-u", "root"], ns, "ups-driver"), spawn(["/lib/nut/upsd", "-F", "-u", "root"], ns, "upsd")]


def ups_card(values):
    """A UPS with a network card of APC in the home network, as far as the driver looks. Returns the agent and a way to change a value."""
    d, base = f"{tmp}/ups-card", ".1.3.6.1.4.1.318.1.1.1."
    os.makedirs(d, exist_ok=True)
    open(f"{d}/agent.conf", "w").write("".join(l + "\n" for l in (
        "agentaddress udp:192.168.1.10:161", 'createUser fw SHA-256 "auth-password" AES "priv-password"', "rouser fw priv", "rwcommunity change 192.168.1.10",
        *(f"override -rw {base}{oid} {kind} {v}" for oid, (kind, v) in values.items()))))
    env = ["env", f"SNMP_PERSISTENT_DIR={d}", f"SNMPCONFPATH={d}", "MIBS="]
    agent = spawn([*env, "snmpd", "-f", "-Le", "-C", "-c", f"{d}/agent.conf", "-I", "-smux,mteTrigger,mteTriggerConf"], "lan", "ups-card")
    return agent, lambda oid, kind, v: sh(f"snmpset -v2c -c change -On 192.168.1.10 {base}{oid} {kind} {v}", "lan")


def serve_radius(server):
    """Runs the server as its unit does, with the files of now."""
    while server:
        p = server.pop()
        p.terminate(); p.wait()  # it has the ports
    d = f"{tmp}/radius"
    shutil.rmtree(d, ignore_errors=True); os.makedirs(d, 0o700); os.makedirs(f"{tmp}/root/run/kvguard-radius", exist_ok=True)
    unit = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../packaging/units/kvguard-radius.service")).read()
    for l in unit.splitlines():
        if l.startswith("LoadCredential="):
            name, path = l.split("=", 1)[1].split(":")
            shutil.copy(f"{tmp}/root{path}", f"{d}/{name}")
    command = next(l for l in unit.splitlines() if l.startswith("ExecStart=")).split("=", 1)[1].replace("${CREDENTIALS_DIRECTORY}", d)
    server.append(spawn(["env", f"CREDENTIALS_DIRECTORY={d}", f"RUNTIME_DIRECTORY={tmp}/root/run/kvguard-radius"] + command.split(), "fw", "radius"))
    wait(lambda: api("GET", "/status/radius")["running"], "the RADIUS server", 20)


def t_radius():
    "people and devices join through the RADIUS server, get their VLAN, and policies know them"
    secret, made = "test-secret-of-the-access-point", "visitor-password"
    keep = json.loads(json.dumps(api("GET", "/config/running")))
    mac = json.loads(sh("ip -j link show v20", "guest").stdout)[0]["address"]
    server = []
    serve = lambda: serve_radius(server)
    open(f"{tmp}/ca.pem", "w").write(api_text("/vpn/ca"))
    def join(password, name="carla", method="PEAP", ca="ca.pem", ns="lan", server="192.168.1.1", domain="radius.ngfw.internal"):
        inner = "auth=MSCHAPV2" if method == "PEAP" else "auth=PAP"
        conf = f'''network={{
 key_mgmt=WPA-EAP
 eap={method}
 identity="{name}"
 anonymous_identity="anonymous"
 password="{password}"
 phase2="{inner}"
 ca_cert="{tmp}/{ca}"
 domain_match="{domain}"
}}
'''
        r = subprocess.run(["ip", "netns", "exec", ns, "eapol_test", "-c", "/dev/stdin", "-a", server, "-s", secret, "-M", mac, "-t", "5"], input=conf, capture_output=True, text=True, timeout=30)
        return r.returncode == 0, r.stdout
    status = lambda: api("GET", "/status/radius")
    last = lambda: (status()["recent"] or [{}])[0]  # follows within seconds
    def f(c):
        c["users"].append({"name": "carla"})
        c["radius"] = {"enabled": True, "from": ["inside"]}
        c["radiusClients"] = [{"name": "ap", "address": "192.168.1.10", "secret": secret}]
        c["networkAccounts"] = [{"name": "carla", "user": "carla", "password": "Grüße aus Dubai'", "vlan": 20}, {"name": "visitor", "password": made}]
        c["devices"].append({"name": "label-printer", "macs": ["00:11:22:33:44:55"], "admit": True, "vlan": 30})
        c["policies"].insert(0, {"name": "carla-inside", "from": "guest", "to": "inside", "users": ["carla"], "action": "allow"})
    assert not status()["enabled"]
    commit(f)
    try:
        assert made not in json.dumps(api("GET", "/config/running")), "the password shows"
        serve()
        sh("ping -c 1 -W 1 192.168.20.1", "guest", check=False)  # the firewall knows its address
        assert not reaches("guest", "192.168.1.10"), "inside before joining"
        for method in ("PEAP", "TTLS"):
            ok, out = join("Grüße aus Dubai'", method=method)
            assert ok, out[-3000:]
            # Other values are random and can begin the same.
            vlans = re.findall(r"Attribute 81 .*\n +Value: (\w+)", out)
            assert vlans == ["3230"] and "Attribute 27 (Session-Timeout)" in out, (vlans, out[-3000:])
        wait(lambda: len(status()["recent"]) == 2 and last()["accepted"], "the answers to show")
        x = wait(lambda: [x for x in status()["connected"] if x["addresses"]], "the address")[0]
        assert x["mac"] == mac and x["user"] == "carla" and x["client"] == "ap" and x["vlan"] == 20 and "192.168.20.10" in x["addresses"], x
        wait(lambda: reaches("guest", "192.168.1.10"), "the policy for carla", 10)

        # What must not work, and why.
        assert not join("wrong password")[0]
        wait(lambda: last().get("reason") == "Wrong password", "the refusal")
        assert not status()["connected"], status()
        wait(lambda: not reaches("guest", "192.168.1.10", timeout=1), "carla to be forgotten", 10)
        assert not join("x", name="nobody")[0]
        wait(lambda: last().get("account") == "nobody", "the refusal")
        assert last()["reason"] == "There is no account with this name", last()
        sh(f"openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out {tmp}/other-ca.pem -subj /CN=other -days 2")
        assert not join("Grüße aus Dubai'", ca="other-ca.pem")[0]
        wait(lambda: "certificate" in last().get("reason", ""), "the refusal")
        assert not join("Grüße aus Dubai'", ns="guest", server="192.168.20.1")[0], "from another zone"

        # A device without a password, as access points and switches ask.
        def ask(name, ns="lan", kind="auth", more=""):
            # Now and then radclient ends right after sending, without waiting
            # for the answer, so it may ask again.
            for _ in range(5):
                r = sh(f"""sh -c 'echo "User-Name={name},User-Password={name},Calling-Station-Id={name}{more}" | radclient -r 1 -t 3 -x 192.168.1.1 {kind} {secret}'""", ns, check=False)
                out = r.stdout + r.stderr
                if "Received A" in out:
                    break
            return out
        got = ask("00-11-22-33-44-55")
        assert "Received Access-Accept" in got and 'Tunnel-Private-Group-Id:0 = "30"' in got, got
        got = ask("001122334466")
        assert "Received Access-Reject" in got and "Tunnel" not in got.split("Received")[1], got
        wait(lambda: last().get("reason") == "This device is not known" and last().get("mac") == "00:11:22:33:44:66", "the unknown device")
        assert "Received Access-Reject" in ask("visitor"), "a password without encryption"
        wait(lambda: last().get("account") == "visitor", "the refusal without encryption")
        assert [x["mac"] for x in status()["connected"]] == ["00:11:22:33:44:55"], status()
        assert "Received Accounting-Response" in ask("00-11-22-33-44-55", kind="acct", more=",Acct-Status-Type=Stop,Acct-Session-Id=1")
        wait(lambda: not status()["connected"], "the printer to leave")

        # Another certificate, that an authority of this firewall signs.
        def chosen(c):
            c["authorities"] = [{"name": "home", "type": "own"}]
            c["certificates"] = [{"name": "wifi", "domains": ["wifi.example.test"], "challenge": "own-authority", "authority": "home"}]
            c["radius"]["certificate"] = "wifi"
        commit(chosen)
        serve()
        assert status()["server"] == "wifi.example.test", status()
        open(f"{tmp}/home-ca.pem", "w").write(api_text("/authorities/home/pem"))
        assert join(made, name="visitor", ca="home-ca.pem", domain="wifi.example.test")[0], "the chosen certificate is not shown"
        assert not join(made, name="visitor")[0], "the earlier certificate is still shown"
        commit(lambda c: (c["radius"].pop("certificate"), c.pop("certificates"), c.pop("authorities")))
        serve()

        # An account without a user, which ends.
        assert join(made, name="visitor")[0]
        commit(lambda c: named(c["networkAccounts"], "visitor").update(expires="2020-01-01T00:00:00Z"))
        serve()
        assert not join(made, name="visitor")[0]
        wait(lambda: last().get("reason") == "This account is off or has ended", "the end")
    finally:
        while server:
            server.pop().terminate()
        commit(lambda c: (c.clear(), c.update(keep)))
    assert not os.path.exists(f"{tmp}/root/etc/kvguard/generated/radius-accounts") and not status()["enabled"]


def remote_radius(ns="lan"):
    """Runs the server of the distribution elsewhere. It knows bob, for passwords and for PEAP."""
    d = f"{tmp}/remote-radius"
    shutil.rmtree(d, ignore_errors=True); shutil.copytree("/etc/freeradius/3.0", d)
    sh(f"openssl req -x509 -newkey rsa:2048 -nodes -keyout {d}/key.pem -out {d}/cert.pem -subj /CN=radius.example.com -addext subjectAltName=DNS:radius.example.com -days 2")
    def edit(name, f):
        s = open(f"{d}/{name}").read(); open(f"{d}/{name}", "w").write(f(s))
    edit("mods-enabled/eap", lambda s: re.sub(r"(private_key_file|certificate_file) = .*", lambda m: f"{m[1]} = {d}/{'key' if 'key' in m[1] else 'cert'}.pem", re.sub(r"\n\s*ca_file = .*", "", s)))
    edit("mods-config/files/authorize", lambda s: 'bob Cleartext-Password := "password of bob"\n\tFilter-Id = "it"\n' + s)
    edit("clients.conf", lambda s: '\nclient firewall {\n\tipaddr = 192.168.1.1\n\tsecret = a-shared-secret\n\trequire_message_authenticator = yes\n}\n')
    edit("radiusd.conf", lambda s: re.sub(r"\n\s*(user|group) = freerad", "", s))
    p = spawn(["freeradius", "-X", "-d", d], ns, "remote-radius")
    wait(lambda: ":1812" in sh("ss -lun", ns).stdout, "the remote RADIUS server", 20)
    return p


def t_remoteradius():
    "people sign in through a remote RADIUS server, also when the first one is down"
    keep = json.loads(json.dumps(api("GET", "/config/running")))
    test = lambda name, **who: api("POST", f"/radius/servers/{name}/test", who)
    def sign_in(name, password):
        who = json.dumps({"username": name, "password": password})
        return sh(f"curl -sk -m 15 -o /dev/null -w '%{{http_code}}' -H 'Content-Type: application/json' -d '{who}' https://192.168.1.1:4443/api/v1/session", "lan", check=False).stdout
    def f(c):
        # Outside sign-in services need an administrator with a password here.
        next(u for u in c["users"] if u["name"] == "admin")["password"] = "a password of the administrator"
        c["groups"] = [*c.get("groups", []), {"name": "helpers", "role": "viewer", "external": ["it"]}]
        c["radiusServers"] = [{"name": "down", "address": "192.168.1.99", "secret": "a-shared-secret", "timeoutSeconds": 1},
                              {"name": "office", "address": "192.168.1.10", "secret": "a-shared-secret"},
                              {"name": "mistake", "address": "192.168.1.10", "secret": "another-secret", "timeoutSeconds": 1}]
        c["radius"] = {"use": "remote", "servers": ["down", "office"]}
        c["signIn"]["providers"] = [{"name": "office", "type": "radius"}]
    server = remote_radius()
    try:
        commit(f)
        assert api("GET", "/status/radius") | {"running": False} == {"enabled": False, "running": False, "remote": ["down", "office"], "connected": [], "recent": []}, api("GET", "/status/radius")
        assert "a-shared-secret" not in json.dumps(api("GET", "/config/running")), "the secret shows"
        x = test("office")
        assert x["answered"] and not x["accepted"], x
        x = test("office", username="bob", password="password of bob")
        assert x["accepted"] and "it" in x["groups"], x
        x = test("office", username="bob", password="another")
        assert x["answered"] and not x["accepted"], x
        for name in ("down", "mistake"):
            assert not test(name)["answered"], name
        # The first server is down, so the second one has to answer.
        assert sign_in("bob", "password of bob") == "200"
        assert sign_in("bob", "another") == "401"
    finally:
        server.terminate(); server.wait()
        commit(lambda c: (c.clear(), c.update(keep)))


def t_ups():
    "a power cut is noticed through the UPS, and the firewall shuts down before the battery is empty"
    def f(c):
        c["ups"] = {"connection": "usb", "driver": "usbhid-ups"}
        c["monitors"] = [{"name": "power", "type": "ups", "target": "", "intervalSeconds": 2, "failures": 1}]
    commit(f)
    ups, kinds = lambda: api("GET", "/status/ups"), lambda: [e["event"] for e in api("GET", "/status/alerts")]
    ps = nut("fw", {"ups.status": "OL", "battery.charge": "90", "battery.runtime": "1800", "device.model": "Test 700"})
    def change(**new):
        for p in ps:
            p.terminate(); p.wait()
        ps[:] = nut("fw", {"battery.runtime": "1800", "device.model": "Test 700", **{k.replace("_", "."): v for k, v in new.items()}})
    try:
        s = wait(lambda: "batteryPercent" in ups() and ups(), "the UPS", 30)  # it comes piece by piece
        assert s["batteryPercent"] == 90 and s["model"].endswith("Test 700") and not s["onBattery"], s
        change(ups_status="OB DISCHRG", battery_charge="60")
        wait(lambda: ups().get("onBattery"), "the power cut", 30)
        wait(lambda: "power-down" in kinds(), "the alert")
        wait(lambda: not api("GET", "/status/monitors")[0]["up"], "the monitor", 20)
        assert "power-shutdown" not in kinds() and not ups().get("shuttingDown")
        change(ups_status="OB DISCHRG", battery_charge="15")
        wait(lambda: ups().get("shuttingDown"), "the shutdown", 30)
        assert "power-shutdown" in kinds()
        change(ups_status="OL CHRG", battery_charge="16")
        wait(lambda: "power-up" in kinds() and not ups().get("shuttingDown"), "the return of the power", 30)
    finally:
        for p in ps:
            p.terminate()
        commit(lambda c: (c.pop("ups", None), c.update(monitors=[])))
    wait(lambda: not ups()["configured"], "the end of watching")


def t_ups_network():
    "a UPS with its own network card tells about a power cut over encrypted SNMP"
    commit(lambda c: c.update(ups={"connection": "snmp", "server": "192.168.1.10", "username": "fw", "password": "auth-password", "authentication": "sha-256", "encryptionPassword": "priv-password"}))
    ups, d, ps = lambda: api("GET", "/status/ups"), f"{tmp}/nut-card", []
    shutil.copytree(f"{tmp}/root/etc/kvguard/generated", d)
    # As the unit does, but not as the user nut.
    env = ["env", f"NUT_CONFPATH={d}", f"NUT_STATEPATH={d}", f"NUT_ALTPIDPATH={d}", f"SNMP_PERSISTENT_DIR={d}", f"SNMPCONFPATH={d}", "MIBS="]
    try:
        card, change = ups_card({"1.1.1.0": ("octet_str", '"Smart-UPS 1500"'), "2.1.1.0": ("integer", 2), "2.2.1.0": ("uinteger", 90), "2.2.3.0": ("timeticks", 180000), "2.2.4.0": ("integer", 1), "4.1.1.0": ("integer", 2), "4.2.3.0": ("uinteger", 25)})
        ps.append(card)
        time.sleep(1)
        ps += [spawn([*env, "/lib/nut/snmp-ups", "-a", "ups", "-F", "-u", "root"], "fw", "ups-driver"), spawn([*env, "/lib/nut/upsd", "-F", "-u", "root"], "fw", "upsd")]
        s = wait(lambda: ups().get("batteryPercent") and ups().get("loadPercent") and ups(), "the UPS", 60)
        assert s["batteryPercent"] == 90 and s["loadPercent"] == 25 and s["runtimeSeconds"] == 1800 and s["model"] == "APC Smart-UPS 1500" and not s["onBattery"], s
        change("4.1.1.0", "i", 3)
        wait(lambda: ups().get("onBattery"), "the power cut", 30)
        assert not ups().get("shuttingDown"), ups()
        change("2.2.1.0", "u", 15)
        wait(lambda: ups().get("shuttingDown"), "the shutdown", 40)
        change("4.1.1.0", "i", 2)
        wait(lambda: not ups().get("onBattery") and not ups().get("shuttingDown"), "the return of the power", 30)
        card.terminate(); card.wait()
        wait(lambda: "network card of the UPS does not answer" in ups().get("error", ""), "the silence", 90)
    finally:
        for p in ps:
            p.terminate()
        commit(lambda c: c.pop("ups", None))


def chrony(ns, conf, name):
    """Runs chrony without letting it touch the clock, which all share."""
    os.makedirs("/run/chrony", mode=0o750, exist_ok=True)
    os.makedirs("/var/lib/chrony", exist_ok=True)
    if "4.5" in sh("chronyd --version").stdout:
        conf = conf.replace("leapseclist", "#")
    open(f"{tmp}/{name}.conf", "w").write(f"pidfile {tmp}/{name}.pid\n" + conf.replace("/etc/chrony/", f"{tmp}/root/etc/chrony/"))
    return spawn(["chronyd", "-x", "-d", "-u", "root", "-f", f"{tmp}/{name}.conf"], ns, name)


def asks(ns, *lines):
    """Asks a time server once. Returns how wrong it says the clock is, or nothing."""
    r = sh("timeout 15 chronyd -Q -u root -t 8 " + " ".join(shlex.quote(l) for l in lines), ns, check=False)
    m = re.search(r"System clock wrong by (-?[\d.]+)", r.stdout + r.stderr)
    return abs(float(m[1])) if m else None


def t_time():
    "the firewall gets the time from a signed server and a GPS receiver, and gives it only to who may ask"
    status = lambda: api("GET", "/status/time")
    source = lambda n: next((x for x in status()["sources"] if x["name"] == n), {})
    receiver = lambda n: next(x for x in status()["receivers"] if x["name"] == n)
    port, inner = os.openpty()
    device, stop, sky = os.ttyname(inner), threading.Event(), threading.Event()
    def gps():
        def say(s):
            os.write(port, f"${s}*{__import__('functools').reduce(lambda a, b: a ^ b, s.encode()):02X}\r\n".encode())
        while not stop.wait(1.05 - time.time() % 1):
            t = time.gmtime()
            say(time.strftime("GNRMC,%H%M%S.00,", t) + ("A" if sky.is_set() else "V") + time.strftime(",5100.0,N,00400.0,E,0.0,0.0,%d%m%y,,,A", t))
            say(time.strftime("GNGGA,%H%M%S.00,5100.0,N,00400.0,E,1,08,1.0,10.0,M,47.0,M,,", t))
    threading.Thread(target=gps, daemon=True).start()
    ptp = os.path.exists("/dev/ptp0")
    open(f"{tmp}/remote.keys", "w").write("5 SHA1 HEX:0102030405060708090A0B0C\n"); os.chmod(f"{tmp}/remote.keys", 0o600)
    remote = chrony("wan", f"local stratum 3\nallow\nkeyfile {tmp}/remote.keys\ncmdport 0\nbindcmdaddress /\n", "remote-time")
    def f(c):
        c["ntp"] = {"servers": []}
        c["timeKeys"] = [{"id": "5", "type": "sha1", "secret": "HEX:0102030405060708090a0b0c"}, {"id": "6", "type": "sha1", "secret": "another one"}]
        c["timeSources"] = [{"name": "office", "type": "server", "address": "203.0.113.1", "key": "5"}, {"name": "roof", "type": "gps", "device": device}]
        if ptp:
            c["timeSources"].append({"name": "host", "type": "clock", "device": "/dev/ptp0"})
        c["acme"] = {"directory": "https://192.0.2.1:14000/dir", "acceptTerms": True}
        c["certificates"] = [{"name": "time", "domains": ["time.example.test"], "challenge": "http", "zone": "outside"}]
    commit(f)
    conf = lambda: open(f"{tmp}/root/etc/chrony/ngfw.conf").read()
    mine = chrony("fw", conf(), "time")
    try:
        assert isinstance(api("GET", "/status/time/devices"), list)
        s = wait(lambda: source("203.0.113.1").get("authenticated") == "key" and source("203.0.113.1")["answered"] and source("203.0.113.1"), "the signed server", 30)
        wait(lambda: status()["synchronized"], "the first source", 30)
        assert abs(s["offsetSeconds"]) < 0.1, s
        assert "satellites" in wait(lambda: receiver("roof").get("error"), "the receiver", 30) and not receiver("roof")["working"]
        sky.set()
        wait(lambda: receiver("roof")["working"] and receiver("roof")["satellites"] == 8, "the fix")
        r = wait(lambda: source("roof").get("answered") and source("roof"), "the time of the receiver", 40)
        assert abs(r["offsetSeconds"]) < 0.3, r
        if ptp:
            wait(lambda: receiver("host")["working"] and source("host").get("answered"), "the clock of the host", 30)

        # Inside gets the time, also under the key. Outside and the guests do not.
        assert asks("lan", "server 192.168.1.1 iburst") is not None, open(f"{tmp}/time.log").read()[-600:]
        assert asks("wan", "server 203.0.113.2 iburst") is None and asks("guest", "server 192.168.20.1 iburst") is None
        assert asks("lan", "server 203.0.113.77 iburst") is None, "nobody has this address"
        assert any(x["address"].endswith("192.168.1.10") for x in status()["clients"]), status()["clients"]

        # A wrong key is not believed. The receiver alone keeps the clock right.
        # The clock of the host goes: it can be a second away from the one of this
        # machine, which the receiver imitates, and of two nobody knows who is right.
        mine.terminate(); mine.wait(); remote.terminate(); remote.wait()
        def g(c):
            named(c["timeSources"], "office")["key"] = "6"
            c["timeSources"] = [t for t in c["timeSources"] if t["name"] != "host"]
            c["ntp"].update(intercept=True, certificate="time")
        remote = chrony("wan", f"local stratum 3\nallow\nkeyfile {tmp}/remote.keys\ncmdport 0\nbindcmdaddress /\n", "remote-time")
        commit(g)
        assert os.stat(f"{tmp}/root/etc/chrony/kvguard.keys").st_mode & 0o007 == 0
        mine = chrony("fw", conf(), "time")
        try:
            wait(lambda: status()["synchronized"] and status()["source"] == "roof", "the receiver", 60)
        except RuntimeError:
            raise RuntimeError(f"the receiver is not followed: {status()}")
        assert source("203.0.113.1")["answered"] == 0 and status()["stratum"] == 1, status()
        # A device that asks somebody else still gets an answer.
        assert asks("lan", "server 203.0.113.77 iburst") is not None
        # And with encryption, from a name that is in the certificate.
        os.makedirs("/etc/netns/lan", exist_ok=True)
        open("/etc/netns/lan/hosts", "w").write("192.168.1.1 time.example.test\n")
        trust = f"ntstrustedcerts {tmp}/root/etc/chrony/kvguard-certificate.pem"
        assert asks("lan", "server time.example.test iburst nts", trust) is not None, open(f"{tmp}/time.log").read()[-600:]
        assert not reaches("wan", "203.0.113.2", 4460) and not reaches("guest", "192.168.20.1", 4460)

        # Unplugged. The time service goes on.
        os.close(inner); stop.set(); time.sleep(1.2); os.close(port); port = None
        wait(lambda: not receiver("roof")["connected"], "the end of the receiver", 20)
        assert status()["answers"] and mine.poll() is None
    finally:
        stop.set()
        for p in (mine, remote):
            p.terminate(); p.wait()
        shutil.rmtree("/etc/netns/lan", ignore_errors=True)
        commit(lambda c: (c.clear(), c.update(plain)))
    assert not os.path.exists(f"{tmp}/root/etc/chrony/kvguard.keys")


def t_ptp():
    "the firewall follows a PTP server and is one itself, with stamps of the kernel and of the network card"
    ports = lambda: {p["interface"]: p for p in api("GET", "/status/time").get("ptp", [])}
    source = lambda n: next((x for x in api("GET", "/status/time")["sources"] if x["name"] == n), {})
    running = []
    def run(ns, name, *cmd):
        running.append(spawn(list(cmd), ns, name))
        return running[-1]
    def service():
        # As its unit does, without the right to set the clock of the machine.
        return run("fw", "ptp", "setpriv", "--bounding-set=-sys_time", f"{bins}/kvguard-ptp", f"{tmp}/root/etc/kvguard/generated/ptp.json")
    def ptp4l(ns, port, name, *more):
        return run(ns, name, "ptp4l", "-i", port, "-m", "-q", f"--uds_address={tmp}/{name}.ptp", f"--uds_ro_address={tmp}/{name}.look", *more)
    def ask(ns, name, what, domain=0):
        return sh(f"pmc -u -b 0 -d {domain} -i {tmp}/{name}.ask -s {tmp}/{name}.look 'GET {what}'", ns, check=False).stdout
    def value(ns, name, what, field, domain=0):
        m = re.search(rf"\b{field}\s+(\S+)", ask(ns, name, what, domain))
        return m and m[1]
    def end():
        for p in running[::-1]:
            p.terminate(); p.wait()
        running.clear()
    cards = os.path.exists(f"{bins}/cards.ko") and sh(f"insmod {bins}/cards.ko", check=False).returncode == 0
    sh("ip netns add exact")
    try:
        # Outside is a server, and the firewall is one for inside.
        def f(c):
            c["ntp"] = {"servers": []}
            c["timeSources"] = [{"name": "precise", "type": "ptp", "interface": "wan0", "domain": 3}]
            c["ptpServers"] = [{"interface": "lan0", "perSecond": 2, "priority": 77}]
        commit(f)
        assert "udp dport { 319, 320 }" in sh("nft list ruleset", "fw").stdout
        ability = {a["interface"]: a for a in api("GET", "/status/time/ports")}
        assert ability["lan0"]["software"] and not ability["lan0"]["hardware"] and "guest20" in ability, ability
        service()
        running.append(chrony("fw", generated_chrony(), "time-ptp"))
        ptp4l("wan", "eth0", "far-server", "-S", "-4", "--serverOnly=1", "--domainNumber=3", "--free_running=1")
        ptp4l("lan", "trunk", "device", "-S", "-4", "--clientOnly=1", "--free_running=1")
        ptp4l("guest", "v20", "stranger", "-S", "-4", "--clientOnly=1", "--free_running=1")
        got = wait(lambda: ports().get("wan0", {}).get("state") == "following" and ports()["wan0"], "the server outside", 40)
        assert got["role"] == "client" and got["source"] == "precise" and got["stamps"] == "software" and got["note"], got
        s = wait(lambda: (x := source("precise")).get("state") == "followed" and x, "chrony to follow it", 60)
        assert abs(s["offsetSeconds"]) < 0.01, s
        wait(lambda: value("lan", "device", "TIME_STATUS_NP", "gmPresent") == "true", "the device inside", 20)
        assert value("lan", "device", "PARENT_DATA_SET", "grandmasterPriority1") == "77"
        wait(lambda: abs(float(value("lan", "device", "CURRENT_DATA_SET", "offsetFromMaster") or 1e9)) < 1e7 and ports()["lan0"].get("requests"), "the time inside", 20)
        # Once the firewall follows something, it says so to the devices.
        wait(lambda: value("lan", "device", "TIME_PROPERTIES_DATA_SET", "timeTraceable") == "1" and value("lan", "device", "TIME_PROPERTIES_DATA_SET", "timeSource") == "0x40", "the quality of the time", 30)
        assert ports()["lan0"]["state"] == "serving" and value("guest", "stranger", "TIME_STATUS_NP", "gmPresent") == "false"
        # The time service starts again, and still gets the time.
        running[-4].terminate(); running[-4].wait()
        running[-4] = chrony("fw", generated_chrony(), "time-ptp")
        wait(lambda: source("precise").get("answered"), "the time after a restart", 40)
        running[-3].terminate(); running[-3].wait()
        wait(lambda: ports()["wan0"]["state"] == "waiting", "the end of the server", 30)
        end()
        assert not api("GET", "/status/time").get("ptp")
        if not cards:
            print("not tried: stamps of a network card. See test/ptp/cards.c", flush=True)
            return

        # The clock of the card outside is a quarter of a second ahead, in TAI.
        sh("ip link set stamp0 netns fw"); sh("ip link set stamp1 netns exact"); sh("ip link set stamp1 up", "exact"); sh("ip link set stamp0 up", "fw")
        mine, other = [sh(f"ethtool -T {p}", ns).stdout for p, ns in (("stamp0", "fw"), ("stamp1", "exact"))]
        mine, other = [re.search(r"(?:Hardware Clock|provider index): (\d+)", x)[1] for x in (mine, other)]
        clock = lambda n: float(re.search(r"is (-?\d+)ns", sh(f"phc_ctl /dev/ptp{n} cmp").stdout)[1]) / 1e9 + 37
        def g(c):
            c["interfaces"].append({"name": "stamp0", "type": "ethernet", "mode": "none"})
            c["ptpServers"] = []
            c["timeSources"] = [{"name": "precise", "type": "ptp", "interface": "stamp0", "transport": "ethernet"}]
        commit(g)
        sh(f"phc_ctl /dev/ptp{other} set adj 37.25")
        assert "stamp0" in [a["interface"] for a in api("GET", "/status/time/ports") if a["hardware"]]
        service(); running.append(chrony("fw", generated_chrony(), "time-ptp"))
        ptp4l("exact", "stamp1", "card-server", "-H", "-2", "--serverOnly=1", "--step_threshold=0.001")
        got = wait(lambda: ports().get("stamp0", {}).get("state") == "following" and ports()["stamp0"], "the card to follow", 50)
        assert got["stamps"] == "hardware" and got["clock"] == f"/dev/ptp{mine}" and not got.get("note"), got
        wait(lambda: abs(clock(mine) - clock(other)) < 2e-3, "the clock of the card", 30)
        s = wait(lambda: (x := source("precise")).get("answered") and x, "chrony to hear it", 40)
        print(f"the card outside differs by {clock(other):.6f} s, chrony found {s['offsetSeconds']:.6f} s", flush=True)
        assert abs(abs(s["offsetSeconds"]) - 0.25) < 0.02 and s["offsetSeconds"] < 0, s
        end()

        # The other way round: the card of the firewall gets the time of the firewall.
        commit(lambda c: c.update(timeSources=[], ptpServers=[{"interface": "stamp0", "transport": "ethernet"}]))
        service()
        ptp4l("exact", "stamp1", "card-client", "-H", "-2", "--clientOnly=1", "--step_threshold=0.001")
        wait(lambda: ports().get("stamp0", {}).get("state") == "serving" and abs(clock(mine)) < 1e-3, "the card to serve", 40)
        assert ports()["stamp0"]["stamps"] == "hardware"
        wait(lambda: abs(clock(other)) < 2e-3, "the time in the other card", 40)
        assert value("exact", "card-client", "TIME_PROPERTIES_DATA_SET", "ptpTimescale") == "1"
        print(f"the clocks of the cards are off by {clock(mine) * 1e9:.0f} ns and {clock(other) * 1e9:.0f} ns", flush=True)
    finally:
        end()
        if sys.exc_info()[0]:
            print("---- PTP", ports(), *(open(f"{tmp}/{n}.log").read()[-2500:] for n in ("ptp", "time-ptp") if os.path.exists(f"{tmp}/{n}.log")), sep="\n", flush=True)
        commit(lambda c: (c.clear(), c.update(plain)))
        sh("ip netns del exact", check=False)
        if cards:
            time.sleep(1)  # a card comes back from a network that ends
            sh("ip link set stamp0 netns 1", "fw", check=False)
            sh("rmmod cards", check=False)


def generated_chrony():
    return open(f"{tmp}/root/etc/chrony/ngfw.conf").read()


@contextlib.contextmanager
def wifi_cards(channels=1):
    "three cards that hear each other: wifi0 of the firewall, and radio in air1 and air2"
    before = api("GET", "/config/running")
    sh(f"modprobe mac80211_hwsim radios=3 channels={channels}")
    phys = sorted((p for p in os.listdir("/sys/class/ieee80211")), key=lambda p: int(p[3:]))[-3:]
    running, spaces = [], ("air1", "air2")
    for n in spaces:
        sh(f"ip netns add {n}")
    for p, (ns, name) in zip(phys, (("fw", "wifi0"), ("air1", "radio"), ("air2", "radio"))):
        dev = os.listdir(f"/sys/class/ieee80211/{p}/device/net")[0]
        sh(f"ip link set {dev} down; ip link set {dev} name wt{p}")
        sh(f"iw phy {p} set netns name {ns}")
        sh(f"ip link set wt{p} name {name}", ns)
        sh(f"ip link set {name} up", ns, check=False)
    card = lambda: next(x for x in api("GET", "/status/wifi") if x["name"] == "wifi0")
    def stop():
        for p in running:
            p.terminate()
        for p in running:
            p.wait()
        running.clear()
    def drive(role, ok=True):
        "does what the units do"
        stop()
        r = sh(f"{bins}/kvguard-wifi prepare {tmp}/root/etc/kvguard/generated/wifi-wifi0.json", "fw", check=False)
        assert (r.returncode == 0) == ok, r.stderr
        if ok:
            running.append(spawn(["hostapd", "/run/kvguard-wifi/wifi0.conf"] if role == "ap" else ["wpa_supplicant", "-D", "nl80211", "-i", "wifi0", "-c", "/run/kvguard-wifi/wifi0.conf"], "fw", "wifi-fw"))
        return r.stderr
    def join(ns, network, address=None, seconds=60):
        open(f"{tmp}/{ns}.conf", "w").write(f"ctrl_interface={tmp}/{ns}\nsae_pwe=2\nnetwork={{\n{network}\n}}\n")
        running.append(spawn(["wpa_supplicant", "-D", "nl80211", "-i", "radio", "-c", f"{tmp}/{ns}.conf"], ns, f"wifi-{ns}"))
        wait(lambda: "Connected to" in sh("iw dev radio link", ns, check=False).stdout and "authorized:\tyes" in sh("iw dev radio station dump", ns).stdout, f"{ns} to join", seconds)  # slow without KVM
        if address:
            sh(f"ip addr replace {address} dev radio", ns)
    def sending():
        wait(lambda: card()["state"] == "sending", "the access point", 25)
    wifi = lambda c: next(i for i in c["interfaces"] if i["name"] == "wifi0")
    try:
        yield types.SimpleNamespace(card=card, stop=stop, drive=drive, join=join, sending=sending, wifi=wifi)
    finally:
        stop()
        commit(lambda c: (c.clear(), c.update(before)))
        for x in ("cable", "homebr"):
            sh(f"ip link del {x}", "fw", check=False)
        for n in spaces:
            sh(f"ip netns del {n}", check=False)
        sh("rmmod mac80211_hwsim", check=False)


def t_wifi():
    "a Wi-Fi card is an access point with two networks, on all bands, and in a bridge with accounts"
    with wifi_cards() as w:
        card, stop, drive, join, sending, wifi = w.card, w.stop, w.drive, w.join, w.sending, w.wifi
        ssid, password = "Zuhause ü", 'horse "battery" 17 \\'
        def setup_ap(c):
            c["interfaces"] += [{"name": "wifi0", "type": "wifi", "mode": "static", "addresses": ["192.168.77.1/24"], "password": password,
                                 "wifi": {"role": "access-point", "ssid": ssid, "country": "BE"}},
                                {"name": "wifi0-guest", "type": "wifi", "parent": "wifi0", "mode": "static", "addresses": ["192.168.78.1/24"],
                                 "wifi": {"role": "access-point", "ssid": "Visitors", "security": "open", "isolate": True}}]
            c["zones"] += [{"name": "home", "interfaces": ["wifi0"], "access": ["ping"]}, {"name": "visitors", "interfaces": ["wifi0-guest"]}]
            c["policies"].append({"name": "home-out", "from": "home", "to": "outside", "action": "allow"})
        # Without a country most channels wait for one, and that is no limit of the card.
        sh("iw reg set 00"); time.sleep(1)
        five = next(b for b in card()["bands"] if b["band"] == "5")
        assert card()["country"] == "00" and five["accessPoint"] and not any(c["accessPoint"] for c in five["channels"]), card()
        assert "without the rules of a country" in five["channels"][0]["reason"], five
        assert set(card()["roles"]) == {"client", "access-point"} and card()["state"] == "off", card()
        commit(setup_ap)
        assert password not in json.dumps(api("GET", "/config/running")), "the password shows"
        drive("ap")
        sending()
        now = card()
        assert (now["channel"], now["width"], now["band"], now["country"]) == (36, 80, "5", "BE"), now
        sh("ip addr replace 192.168.77.1/24 dev wifi0; ip netns exec fw ip addr replace 192.168.78.1/24 dev wifi0-guest", "fw")
        # As numbers, because a phone sends these bytes too.
        join("air1", f"ssid={ssid.encode().hex()}\nkey_mgmt=SAE\nieee80211w=2\npsk=\"{password}\"", "192.168.77.2/24")
        sh("ip route replace default via 192.168.77.1", "air1")
        join("air2", 'ssid="Visitors"\nkey_mgmt=NONE', "192.168.78.2/24")
        sh("ip route replace default via 192.168.78.1", "air2")
        assert pings("air1", "192.168.77.1") and seen_as("air1", "203.0.113.1", 80) == "203.0.113.2"
        assert not pings("air2", "192.168.78.1") and not reaches("air2", "203.0.113.1", 80), "nothing allows the visitors"
        nets = {n["interface"]: n for n in card()["networks"]}
        mac = sh("cat /sys/class/net/radio/address", "air1").stdout.strip()
        assert [d["mac"] for d in nets["wifi0"]["devices"]] == [mac] and len(nets["wifi0-guest"]["devices"]) == 1 and nets["wifi0"]["ssid"] == ssid, nets

        # WPA2 on the same network, other bands and widths, and a channel that is not allowed.
        stop()
        drive("ap"); sending()
        join("air1", f"ssid={ssid.encode().hex()}\nkey_mgmt=WPA-PSK\npsk=\"{password}\"", "192.168.77.2/24")
        assert pings("air1", "192.168.77.1"), "WPA2"
        for band, channel, width, security, want in (("2.4", 11, 40, "wpa3", 40), ("5", 44, 40, "wpa3", 40), ("6", None, None, "wpa3", 80), ("5", 149, 160, "wpa3", 20)):
            def change(c):
                w = wifi(c)["wifi"]
                for k, v in (("band", band), ("channel", channel), ("width", width), ("security", security)):
                    w.pop(k, None)
                    if v: w[k] = v
                if channel == 149: w["country"] = "JP"
                next(i for i in c["interfaces"] if i["name"] == "wifi0-guest")["wifi"]["security"] = "open"
            commit(change)
            if channel == 149:  # not in Japan
                said = drive("ap", ok=False)
                assert "149" in said and "not allowed in this country" in said and "36, 40" in said, said
                assert card()["problem"].lower().startswith("channel 149"), card()
                assert any(i["name"] == "wifi0" and "149" in i.get("problem", "") for i in api("GET", "/status/interfaces"))
                continue
            drive("ap"); sending()
            now = card()
            assert (now["band"], now["width"]) == (band, want), now
            if band == "6":
                join("air1", f"ssid={ssid.encode().hex()}\nkey_mgmt=SAE\nieee80211w=2\npsk=\"{password}\"", "192.168.77.2/24")
                assert pings("air1", "192.168.77.1"), "6 GHz"

        # Everybody with an account of their own, on the same network as a cable.
        stop()
        def accounts(c):
            c["interfaces"] = [i for i in c["interfaces"] if i["name"] != "wifi0-guest"]
            c["zones"] = [z for z in c["zones"] if z["name"] != "visitors"]
            i = wifi(c); i.pop("password"); i.pop("addresses"); i.update(mode="none", ipv6Mode="off")
            i["wifi"] = {"role": "access-point", "ssid": ssid, "country": "BE", "security": "accounts"}
            c["interfaces"].append({"name": "homebr", "type": "bridge", "members": ["wifi0"], "mode": "static", "addresses": ["192.168.77.1/24"]})
            next(z for z in c["zones"] if z["name"] == "home")["interfaces"] = ["homebr"]
            c["radius"] = {"enabled": True}
            c["networkAccounts"] = [{"name": "carla", "password": "a password of Carla"}]
        commit(accounts)
        server = []
        serve_radius(server)
        sh("ip link add homebr type bridge; ip netns exec fw ip addr flush dev wifi0; ip netns exec fw ip addr add 192.168.77.1/24 dev homebr; ip netns exec fw ip link set homebr up", "fw")
        drive("ap"); sending()
        open(f"{tmp}/ca.pem", "w").write(api_text("/vpn/ca"))
        join("air1", f'ssid={ssid.encode().hex()}\nkey_mgmt=WPA-EAP\neap=PEAP\nidentity="carla"\npassword="a password of Carla"\nphase2="auth=MSCHAPV2"\nca_cert="{tmp}/ca.pem"\ndomain_match="radius.ngfw.internal"', "192.168.77.2/24")
        assert pings("air1", "192.168.77.1") and seen_as("air1", "203.0.113.1", 80) == "203.0.113.2", "through the bridge"
        for p in server:
            p.terminate(); p.wait()
        stop()

        # The same with a RADIUS server elsewhere, after one that does not answer.
        def remote(c):
            c["radius"] = {"use": "remote", "servers": ["down", "office"]}
            c["radiusServers"] = [{"name": "down", "address": "192.168.1.99", "secret": "x"}, {"name": "office", "address": "192.168.1.10", "secret": "a-shared-secret", "accounting": True}]
        commit(remote)
        p = remote_radius()
        drive("ap"); sending()
        join("air1", f'ssid={ssid.encode().hex()}\nkey_mgmt=WPA-EAP\neap=PEAP\nidentity="bob"\npassword="password of bob"\nphase2="auth=MSCHAPV2"\nca_cert="{tmp}/remote-radius/cert.pem"\ndomain_match="radius.example.com"', "192.168.77.2/24", 180)  # hostapd takes 45 seconds to leave the first server
        assert pings("air1", "192.168.77.1"), "through the remote RADIUS server"
        p.terminate(); p.wait()
        stop()


def t_wificlient():
    "a Wi-Fi card joins a network of somebody else, also in a bridge"
    with wifi_cards() as w:
        card, stop, drive, join, sending, wifi = w.card, w.stop, w.drive, w.join, w.sending, w.wifi
        # Now the firewall joins a network of somebody else.
        sh("ip link add airbr type bridge; ip netns exec air1 ip addr add 192.168.79.1/24 dev airbr; ip netns exec air1 ip link set airbr up", "air1")
        open(f"{tmp}/other.conf", "w").write("interface=radio\nbridge=airbr\ndriver=nl80211\nssid=Hotel\nhw_mode=g\nchannel=1\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=hotel-secret\nwds_sta=1\nwds_bridge=airbr\n")
        other = spawn(["hostapd", f"{tmp}/other.conf"], "air1", "wifi-other")
        def client(secret, bridge=False):
            def f(c):
                c["interfaces"] = [i for i in c["interfaces"] if i["name"] != "wifi0"]
                i = {"name": "wifi0", "type": "wifi", "mode": "none", "password": secret, "wifi": {"role": "client", "ssid": "Hotel"}}
                c["interfaces"].append(i)
                if bridge:
                    i["ipv6Mode"] = "off"; i["wifi"]["fourAddress"] = True
                    c["interfaces"].append({"name": "homebr", "type": "bridge", "members": ["wifi0"], "mode": "none", "ipv6Mode": "off"})
                c["zones"] = [z for z in c["zones"] if z["name"] != "home"] + [{"name": "home", "interfaces": ["homebr" if bridge else "wifi0"], "access": ["ping"]}]
            commit(f)
        client("wrong-secret")
        seen = wait(lambda: [n for n in api("POST", "/tools/wifi-scan", {"interface": "wifi0"}) if n["ssid"] == "Hotel"], "the other network", 20)[0]
        assert seen["security"] == "wpa2" and seen["channel"] == 1 and seen["band"] == "2.4", seen
        drive("client")
        wait(lambda: "password" in card().get("problem", ""), "the refusal", 40)
        client("hotel-secret")
        drive("client")
        wait(lambda: card()["state"] == "connected", "the connection", 25)
        now = card()
        assert now["ssid"] == "Hotel" and now["signalDbm"] < 0 and now["band"] == "2.4", now
        sh("ip addr add 192.168.79.2/24 dev wifi0", "fw")
        wait(lambda: pings("fw", "192.168.79.1"), "traffic as a client")

        # In a bridge, a device behind it gets through with its own address.
        client("hotel-secret", bridge=True)
        drive("client")
        sh("ip addr flush dev wifi0; ip netns exec fw ip link add homebr type bridge; ip netns exec fw ip link set homebr up; ip netns exec fw ip link set wifi0 master homebr", "fw")
        sh("ip link add cable netns fw type veth peer name eth9 netns air2")
        sh("ip link set cable master homebr up", "fw"); sh("ip addr add 192.168.79.3/24 dev eth9; ip netns exec air2 ip link set eth9 up", "air2")
        wait(lambda: card()["state"] == "connected", "the connection of the bridge", 25)
        sh("nft add table bridge t", "fw", check=False)
        wait(lambda: pings("air2", "192.168.79.1"), "a device behind the bridge", 15)
        there = sh("ip neigh show 192.168.79.3", "air1").stdout
        assert sh("cat /sys/class/net/eth9/address", "air2").stdout.strip() in there, there
        other.terminate(); other.wait()


def wifi_both(channels):
    with wifi_cards(channels) as w:
        card, stop, join = w.card, w.stop, w.join
        assert card()["together"] == ("same-channel" if channels == 1 else "any-channel"), card()
        def setup(c):
            c["interfaces"] += [{"name": "wifi0", "type": "wifi", "mode": "static", "addresses": ["192.168.77.1/24"], "password": "blue horse 17",
                                 "wifi": {"role": "access-point", "ssid": "Home", "country": "BE"}},
                                {"name": "up0", "type": "wifi", "parent": "wifi0", "mode": "none", "password": "hotel-secret", "wifi": {"role": "client", "ssid": "Hotel"}}]
            c["zones"].append({"name": "home", "interfaces": ["wifi0", "up0"], "access": ["ping"]})
        commit(setup)
        # What the card can't do is refused before a commit.
        def much(c):
            c["interfaces"][-2]["wifi"].update(channel=144)
        d = edit(much)
        assert any("no channel 144" in p["message"] for p in d["problems"]), d["problems"]
        api("POST", "/config/commit", {"revision": d["revision"]}, want=(422, 409, 400))
        api("DELETE", "/config/draft")
        sh("ip addr add 192.168.79.1/24 dev radio", "air1")
        def hotel(channel):
            open(f"{tmp}/other.conf", "w").write(f"interface=radio\ndriver=nl80211\nssid=Hotel\nhw_mode=g\nchannel={channel}\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=hotel-secret\n")
            return spawn(["hostapd", f"{tmp}/other.conf"], "air1", "wifi-other")
        plan = lambda i: f"{tmp}/root/etc/kvguard/generated/wifi-{i}.json"
        ended, now = threading.Event(), []
        def unit(i, *run):
            "starts it again when it ends, like systemd"
            while not ended.is_set():
                if sh(f"{bins}/kvguard-wifi prepare {plan(i)}", "fw", check=False).returncode == 0 and not ended.is_set():
                    now.append(spawn(list(run), "fw", f"wifi-{i}")); now[-1].wait()
                time.sleep(1)
        other = hotel(1)
        both = [threading.Thread(target=unit, args=a, daemon=True) for a in (("wifi0", "hostapd", "/run/kvguard-wifi/wifi0.conf"), ("up0", "wpa_supplicant", "-D", "nl80211", "-i", "up0", "-c", "/run/kvguard-wifi/up0.conf"))]
        for t in both:
            t.start()
        follow = spawn([f"{bins}/kvguard-wifi", "follow", plan("wifi0")], "fw", "wifi-follow")
        try:
            works = lambda: card()["state"] == "sending" and card().get("client", {}).get("active")
            wait(works, "both", 90)
            x = card()
            assert (x["client"]["ssid"], x["client"]["channel"]) == ("Hotel", 1), x
            assert (x["band"], x["channel"]) == (("2.4", 1) if channels == 1 else ("5", 36)), x
            sh("ip addr replace 192.168.77.1/24 dev wifi0; ip netns exec fw ip addr replace 192.168.79.2/24 dev up0", "fw")
            join("air2", 'ssid="Home"\nkey_mgmt=WPA-PSK\npsk="blue horse 17"', "192.168.77.2/24")
            wait(lambda: pings("air2", "192.168.77.1") and pings("fw", "192.168.79.1"), "traffic on both", 20)
            if channels == 1:
                # The other network moves, and ours goes along.
                other.terminate(); other.wait()
                other = hotel(6)
                wait(lambda: works() and card()["channel"] == card()["client"]["channel"] == 6, "the move", 120)
                wait(lambda: pings("fw", "192.168.79.1"), "traffic after the move", 20)
            else:
                assert follow.wait(10) == 0, "a card with two channels needs nobody to follow"
        finally:
            ended.set()
            for p in now + [follow, other]:
                p.terminate()
            for t in both:
                t.join(30)
        # Without the client in the configuration, its interface goes.
        commit(lambda c: (c["interfaces"].pop(), c["zones"][-1]["interfaces"].remove("up0")))
        sh(f"{bins}/kvguard-wifi leave {plan('up0')}", "fw")
        assert "up0" not in sh("ip -o link", "fw").stdout and "kvguard-try" not in sh("ip -o link", "fw").stdout


def t_wifiboth():
    "a Wi-Fi card with one channel is an access point and a client at once, and the access point follows the client"
    wifi_both(1)


def t_wifichannels():
    "a Wi-Fi card with two channels is an access point and a client at once, each on its own"
    wifi_both(2)


def t_mobile():
    "a mobile connection takes over when the main one is out, on demand, and gives back"
    sh("ip link add wwan0 netns fw type veth peer name cell0 netns wan")
    sh("ip addr add 100.64.9.1/24 dev cell0", "wan"); sh("ip link set cell0 up", "wan")
    # The network gives the first half of the IPv6 address by announcing it.
    for x in ("ip addr add fe80::9:1/64 dev cell0 nodad", "ip addr add 2001:db8:9::1/64 dev cell0 nodad", "ip addr add 2001:db8:f6::8/128 dev lo"):
        sh(x, "wan")
    sh("ip -6 route replace default via 2001:db8:1::1", "fw")
    cell = dnsmasq("wan", "port=0\nbind-interfaces\ninterface=cell0\nenable-ra\ndhcp-range=2001:db8:9::,ra-only,64\nra-param=cell0,5,60", "cell")
    six = lambda: sh("nc -s 2001:db8:2::10 -w 2 2001:db8:f6::8 80", "lan", check=False).stdout.strip()
    listen("wan", 8112, "main-line")
    test = listen("wan", 8113, "provider")
    modem = subprocess.Popen([f"{bins}/fakemodem"], stdout=open(f"{tmp}/fakemodem.log", "ab"), stderr=subprocess.STDOUT); procs.append(modem)
    said = lambda: open(f"{tmp}/fakemodem.log").read()
    state, far = lambda: (api("GET", "/status/mobile") or [{"connected": False, "active": False, "state": ""}])[0], "198.51.100.8"  # an earlier test blocks .7
    def f(c):
        c["monitors"] = [{"name": "provider", "type": "tcp", "target": "203.0.113.1", "port": 8113, "interface": "wan0", "intervalSeconds": 2, "failures": 2}]
        c["interfaces"].append({"name": "wwan0", "type": "mobile", "mode": "none", "mobile": {"apn": "internet", "pin": "1111", "monitor": "provider"}})
        next(z for z in c["zones"] if z["name"] == "outside")["interfaces"].append("wwan0")
    commit(f)
    # A wrong PIN is tried once only.
    wait(lambda: "refused" in state().get("error", ""), "the refusal", 20)
    time.sleep(5)
    assert said().count("pin 1111") == 1 and "protect" in state()["error"], state()
    m = lambda c: next(i for i in c["interfaces"] if i["name"] == "wwan0")["mobile"]
    commit(lambda c: m(c).update(pin="1234"))
    time.sleep(3)
    assert "pin 1234" not in said(), "a card with two tries left was put at risk"
    modem.terminate(); modem.wait()
    modem = subprocess.Popen([f"{bins}/fakemodem"], stdout=open(f"{tmp}/fakemodem.log", "ab"), stderr=subprocess.STDOUT); procs.append(modem)
    s = wait(lambda: state()["connected"] and state(), "the mobile connection", 40)
    assert s["technology"] == "4G" and s["operator"] == "Test Mobile" and not s["active"], s
    assert "connect internet false" in said()
    assert seen_as("lan", far, 80) == "203.0.113.2", "the mobile connection is used too early"
    wait(lambda: "2001:db8:9::9:2" in sh("ip addr show wwan0", "fw").stdout, "the IPv6 address", 20)
    wait(lambda: six() == "2001:db8:2::10", "IPv6 over the main line")
    # The provider has trouble, while the link stays.
    old = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-c", f"import socket,time; s=socket.create_connection(('{far}',8112)); time.sleep(300)"]); procs.append(old)
    quiet = spawn(["nc", "-6", "-lk", "8114"], "wan", "quiet")
    time.sleep(1)
    old6 = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-c", "import socket,time,sys\ns=socket.create_connection(('2001:db8:f6::8',8114))\nwhile 1:\n time.sleep(1)\n try: s.send(b'x')\n except ConnectionError: sys.exit(7)"]); procs.append(old6)
    time.sleep(4)
    assert old6.poll() is None, "the long IPv6 connection does not work"
    test.terminate(); test.wait()
    wait(lambda: state()["active"] and seen_as("lan", far, 80) == "100.64.9.2", "the takeover", 40)
    # New traffic goes the new way a moment before the old connections end.
    wait(lambda: not sh("conntrack -L -p tcp --dport 8112", "fw", check=False).stdout.strip(), "the end of the old connection", 5)
    wait(lambda: six() == "2001:db8:9::9:2", "IPv6 over the mobile connection")
    assert old6.wait(20) == 7, "an old IPv6 connection hangs"
    assert "mobile-down" in [e["event"] for e in api("GET", "/status/alerts")]
    test = listen("wan", 8113, "provider")
    wait(lambda: seen_as("lan", far, 80) == "203.0.113.2", "the return", 40)
    wait(lambda: six() == "2001:db8:2::10", "the return of IPv6")
    # On demand, the modem stays off until the link of the main line goes.
    commit(lambda c: m(c).update(onDemand=True))
    wait(lambda: "disconnect" in said() and state()["state"] == "waiting" and not state()["connected"], "the modem to wait", 20)
    sh("ip link set eth0 down", "wan")
    try:
        wait(lambda: seen_as("lan", far, 80) == "100.64.9.2", "the takeover on demand", 60)
    finally:
        sh("ip link set eth0 up", "wan")
        sh("ip -6 addr add 2001:db8:1::1/64 dev eth0", "wan", check=False)
        sh("ip -6 route add 2001:db8:2::/64 via 2001:db8:1::2", "wan", check=False)
        sh("ip route add 192.168.0.0/16 via 203.0.113.2", "wan", check=False)
    wait(lambda: seen_as("lan", far, 80) == "203.0.113.2", "the return", 40)
    def g(c):
        c["interfaces"] = [i for i in c["interfaces"] if i["name"] != "wwan0"]
        z = next(z for z in c["zones"] if z["name"] == "outside"); z["interfaces"].remove("wwan0")
        c["monitors"] = []
    commit(g)
    wait(lambda: "100.64.9.2" not in sh("ip addr show wwan0", "fw").stdout, "the end of the connection", 20)
    wait(lambda: not api("GET", "/status/mobile"), "the end of watching")
    modem.terminate(); modem.wait()  # another test has its own on the same bus
    cell.terminate(); cell.wait(); quiet.terminate(); quiet.wait()
    sh("ip addr del 2001:db8:f6::8/128 dev lo", "wan"); sh("ip -6 route del default via 2001:db8:1::1", "fw", check=False)


MDNS = """
import socket, struct, sys, time
me, how = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", 5353)); s.settimeout(4)
s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + socket.inet_aton(me))
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(me)); s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
q, a = b"\\0\\0\\0\\0-question", b"\\0\\0\\x84\\0-answer!!"
if how == "device":
    s.settimeout(15); print("ready", flush=True)
    while True:
        d, src = s.recvfrom(999)
        # Answers go to the sender alone when it asks for that.
        if d == q: s.sendto(a, src if "alone" in sys.argv else ("224.0.0.251", 5353))
s.sendto(q, ("224.0.0.251", 5353))
n = 0
try:
    while True:
        if s.recvfrom(999)[0] == a: n += 1
        s.settimeout(1)
except TimeoutError: pass
print("answers", n)
"""


def t_discovery():
    "devices find each other across networks, but only where it is on"
    ask = lambda: subprocess.run(["ip", "netns", "exec", "guest", sys.executable, "-c", MDNS, "192.168.20.10", "ask"], capture_output=True, text=True).stdout.strip()
    for how in ([], ["alone"]):
        dev = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, "-c", MDNS, "192.168.1.10", "device", *how], stdout=subprocess.PIPE, text=True)
        procs.append(dev)
        dev.stdout.readline()
        if not how:
            assert ask() == "answers 0", "found without the setting"
            commit(lambda c: c.update(mdns={"interfaces": ["lan0", "guest20"]}))
            wait(lambda: ":5353" in sh("ss -lun", "fw").stdout, "the repeater")
            time.sleep(0.5)
        got = ask()
        assert got == "answers 1", f"{got}, {how}"
        dev.kill(); dev.wait()


def t_television():
    "multicast reaches a receiver that asks for it, when a policy allows it"
    def f(c):
        c["igmpProxy"] = {"upstream": "wan0", "downstream": ["lan0"]}
        c["addresses"].append({"name": "television", "type": "static", "values": ["239.1.1.0/24"]})
        c["policies"].append({"name": "television", "from": "outside", "to": "inside", "destinations": ["television"], "action": "allow"})
    commit(f)
    open(f"{tmp}/igmpproxy.conf", "w").write(generated("igmpproxy.conf"))
    spawn(["igmpproxy", "-n", f"{tmp}/igmpproxy.conf"], "fw", "igmpproxy")
    send = "import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.setsockopt(0,33,8)\ns.setsockopt(0,32,socket.inet_aton('203.0.113.1'))\nwhile 1:\n for g in ('239.1.1.5','239.2.2.5'): s.sendto(b'tv',(g,5000))\n time.sleep(.1)"
    spawn([sys.executable, "-c", send], "wan", "tv")
    def watch(group):
        code = f"import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('',5000));s.settimeout(8)\ns.setsockopt(0,35,socket.inet_aton('{group}')+socket.inet_aton('192.168.1.10'))\nprint(s.recv(9).decode())"
        return subprocess.run(["ip", "netns", "exec", "lan", sys.executable, "-c", code], capture_output=True, text=True).stdout.strip()
    time.sleep(2)
    assert watch("239.1.1.5") == "tv", sh("ip mroute", "fw").stdout or "no multicast route"
    assert watch("239.2.2.5") == "", "a group that no policy allows"


def dnsmasq(ns, conf, name):
    open(f"{tmp}/{name}.conf", "w").write(conf.replace("/var/lib/kvguard/", f"{tmp}/").replace("=/etc/kvguard/", f"={tmp}/root/etc/kvguard/") + "\nuser=root\n")
    return spawn(["dnsmasq", "-k", f"--conf-file={tmp}/{name}.conf", f"--pid-file={tmp}/{name}.pid", "--log-facility=-"], ns, name)


def lease(ns, dev, script="/bin/true"):
    if os.path.exists(f"{tmp}/dhclient-{ns}.leases"):
        os.remove(f"{tmp}/dhclient-{ns}.leases")
    r = subprocess.run(["ip", "netns", "exec", ns, "timeout", "15", "dhclient", "-1", "-v", "-sf", script, "-lf", f"{tmp}/dhclient-{ns}.leases", "-pf", f"{tmp}/dhclient.pid", dev], capture_output=True, text=True)
    sh(f"kill $(cat {tmp}/dhclient.pid)", check=False)
    return r.stderr


def t_relay():
    "DHCP options are handed out, and a relay reaches a server in another network"
    def options(c):
        next(d for d in c["dhcp"] if d["interface"] == "guest20")["options"] = [{"code": "66", "value": "boot.example"}, {"code": "42", "value": "192.168.20.7,192.168.20.8"}, {"code": "252", "value": "http://x/wpad", "always": True}]
    commit(options)
    p = dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq")
    script = f"{tmp}/dhcp-script"
    open(script, "w").write(f"#!/bin/sh\nenv > {tmp}/dhcp-env\n"); os.chmod(script, 0o755)
    try:
        time.sleep(1)
        assert "bound to 192.168.20.1" in lease("guest", "v20", script)
        env = open(f"{tmp}/dhcp-env").read()
        assert "new_ntp_servers=192.168.20.7 192.168.20.8" in env and "252" in env, env
    finally:
        p.terminate(); p.wait()
    def relay(c):
        c["dhcp"] = [d for d in c["dhcp"] if d["interface"] != "guest20"]
        c["dhcpRelay"] = [{"interface": "guest20", "servers": ["192.168.1.10"]}]
    commit(relay)
    p = dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq")
    q = dnsmasq("lan", "port=0\nbind-interfaces\ninterface=trunk\ndhcp-range=192.168.20.77,192.168.20.77,255.255.255.0,2m\ndhcp-leasefile=/var/lib/kvguard/other", "dhcp-server")
    try:
        time.sleep(1)
        out = lease("guest", "v20")
        assert "bound to 192.168.20.77" in out, out[-400:]
    finally:
        p.terminate(); q.terminate(); p.wait()


DOT = """
import socket, ssl, struct, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1])
l = socket.create_server(("0.0.0.0", 853))
def serve(c):
    try:
        c = ctx.wrap_socket(c, server_side=True)
        while True:
            n = c.recv(2)
            if len(n) < 2: return
            q = c.recv(struct.unpack("!H", n)[0])
            end = q.index(b"\\0", 12) + 5
            typ = struct.unpack("!H", q[end-4:end-2])[0]
            ans = b"\\xc0\\x0c\\0\\x01\\0\\x01\\0\\0\\0\\x3c\\0\\x04\\x5d\\xb8\\xd7\\x0e" if typ == 1 else b""
            r = q[:2] + b"\\x81\\x80\\0\\x01" + (b"\\0\\x01" if ans else b"\\0\\0") + b"\\0\\0\\0\\0" + q[12:end] + ans
            c.sendall(struct.pack("!H", len(r)) + r)
    except Exception as e: print(e, flush=True)
while True: threading.Thread(target=serve, args=(l.accept()[0],), daemon=True).start()
"""


def t_encrypted_dns():
    "names are asked over TLS, a wrong certificate is refused, and a chosen domain goes elsewhere"
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout {tmp}/dot.key -out {tmp}/dot.crt -days 2 -subj /CN=dns.test -addext subjectAltName=DNS:dns.test")
    open(f"{tmp}/dot.pem", "w").write(open(f"{tmp}/dot.crt").read() + open(f"{tmp}/dot.key").read())
    spawn([sys.executable, "-c", DOT, f"{tmp}/dot.pem"], "wan", "dot")
    other = dnsmasq("lan", "no-resolv\nbind-interfaces\ninterface=trunk\nno-hosts\naddress=/corp.example/192.168.1.99", "corp-dns")
    ask = lambda n: sh(f"dig +short +time=3 +tries=1 @192.168.1.1 {n}", "lan", check=False).stdout.strip()
    try:
        for name, want in (("dns.test", "93.184.215.14"), ("other.test", "")):
            def f(c):
                c["dns"]["encryptedForwarders"] = [{"name": name, "addresses": ["203.0.113.1"]}]
                c["dns"]["domains"] = [{"name": "corp.example", "servers": ["192.168.1.10"]}]
                c["dns"]["forwarders"] = ["203.0.113.1"]
            commit(f)
            conf = generated("unbound.conf").replace("/etc/ssl/certs/ca-certificates.crt", f"{tmp}/dot.crt")
            open(f"{tmp}/unbound.conf", "w").write(conf)
            u = spawn(["unbound", "-d", "-p", "-c", f"{tmp}/unbound.conf"], "fw", "unbound")
            d = dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq")
            try:
                wait(lambda: ask("www.corp.example") == "192.168.1.99", "the chosen server")
                got = ask("www.example.net")
                assert got == want or (want == "" and "93.184" not in got), f"{name}: {got}"
            finally:
                u.terminate(); d.terminate(); u.wait(); d.wait()
    finally:
        other.terminate()


def t_ipv6_nat():
    "port forwards, a shared address and a translated network work with IPv6"
    def f(c):
        ifs = {i["name"]: i for i in c["interfaces"]}
        ifs["lan0"]["addresses"].append("fd00:1::1/64")
        c["networkTranslations"] = [{"name": "whole", "to": "outside", "inside": "fd00:1::/64", "outside": "2001:db8:77::/64"}]
        next(x for x in c["standards"] if x["to"] == "outside")["sender"]["ipv6"] = True
        c["services"].append({"name": "six-nine", "protocol": "tcp", "ports": ["9006"]})
        c["policies"].append({"name": "six", "from": "outside", "services": ["six-nine"], "action": "allow", "sendTo": {"address": "2001:db8:2::10", "port": "80"}})
        c["addresses"].append({"name": "six-server", "type": "static", "values": ["2001:db8:2::10", "fd00:1::10"]})
        c["services"].append({"name": "six-web", "protocol": "tcp", "ports": ["80"]})
        c["policies"].append({"name": "six-publish", "from": "outside", "to": "inside", "destinations": ["six-server"], "services": ["six-web"], "action": "allow"})
    # An earlier test can have left the device another address, from an announcement.
    assert sh("nc -s 2001:db8:2::10 -w 2 2001:db8:1::1 80", "lan", check=False).stdout.strip() == "2001:db8:2::10", "translated without a rule"
    sh("ip addr add fd00:1::1/64 dev lan0", "fw", check=False)
    sh("ip addr add fd00:1::10/64 dev trunk", "lan")
    sh("ip -6 route add 2001:db8:77::/64 via 2001:db8:1::2", "wan")
    try:
        commit(f)
        assert seen_as("wan", "2001:db8:1::2", 9006) == "2001:db8:1::1", "the port forward"
        assert sh("nc -s 2001:db8:2::10 -w 2 2001:db8:1::1 80", "lan", check=False).stdout.strip() == "2001:db8:1::2", "the shared address"
        assert sh("nc -s fd00:1::10 -w 2 2001:db8:1::1 80", "lan", check=False).stdout.strip() == "2001:db8:77::10", "the translated network"
        assert seen_as("wan", "2001:db8:77::10", 80) == "2001:db8:1::1", "the translated network from outside"
        assert not reaches("wan", "2001:db8:77::10", 8443) and not reaches("wan", "2001:db8:1::2", 4443)
    finally:
        sh("ip addr del fd00:1::10/64 dev trunk", "lan", check=False)
        sh("ip -6 route del 2001:db8:77::/64", "wan", check=False)
        commit(lambda c: (c.clear(), c.update(json.loads(json.dumps(plain)))))
        sh("ip addr del fd00:1::1/64 dev lan0", "fw", check=False)


def t_interface_object():
    "an address object follows the network of an interface when the provider changes it"
    def f(c):
        c["addresses"].append({"name": "nas-six", "type": "interface", "interfaces": ["lan0"], "hostPart": "::10"})
        c["policies"].append({"name": "nas-six", "from": "outside", "to": "inside", "destinations": ["nas-six"], "action": "allow"})
    sh("ip -6 route add 2001:db8:3::/64 via 2001:db8:1::2", "wan")
    sh("ip addr add 2001:db8:3::10/64 dev trunk", "lan")
    try:
        commit(f)
        wait(lambda: reaches("wan", "2001:db8:2::10", timeout=1), "the device")
        assert not reaches("wan", "2001:db8:3::10")
        sh("ip addr add 2001:db8:3::1/64 dev lan0", "fw")
        sh("ip addr del 2001:db8:2::1/64 dev lan0", "fw")
        sh("ip -6 route add 2001:db8:2::/64 dev lan0", "fw")
        wait(lambda: reaches("wan", "2001:db8:3::10", timeout=1), "the device in the new network", 15)
        assert not reaches("wan", "2001:db8:2::10"), "the old network is still open"
    finally:
        sh("ip -6 route del 2001:db8:2::/64 dev lan0", "fw", check=False)
        sh("ip addr add 2001:db8:2::1/64 dev lan0", "fw", check=False)
        sh("ip addr del 2001:db8:3::1/64 dev lan0", "fw", check=False)
        sh("ip addr del 2001:db8:3::10/64 dev trunk", "lan", check=False)
        sh("ip -6 route del 2001:db8:3::/64", "wan", check=False)
        commit(lambda c: (c.clear(), c.update(json.loads(json.dumps(plain)))))


def t_nat64():
    "devices with only IPv6 reach IPv4 servers by name, and policies about IPv4 addresses hold for them"
    # tayga refuses the documentation networks of this test below 64:ff9b::/96.
    four = lambda a: "2001:db8:64::" + ipaddress.ip_address(a).packed.hex(":", 2)
    def f(c):
        c["nat64"] = {"enabled": True, "zone": "outside", "prefix": "2001:db8:64::/96", "ipv6OnlyNetworks": ["lan0"]}
        c["dns"]["domains"] = [{"name": "example", "servers": ["203.0.113.1"]}]  # the only names that may lead to test networks
        c["addresses"].append({"name": "bad-four", "type": "static", "values": ["198.51.100.7"]})
        c["policies"].insert(0, {"name": "no-bad-four", "from": "inside", "to": "outside", "destinations": ["bad-four"], "action": "reject"})
    server = dnsmasq("wan", "no-resolv\nno-hosts\nbind-interfaces\ninterface=eth0\naddress=/four.example/203.0.113.1\naddress=/both.example/203.0.113.1\naddress=/both.example/2001:db8:1::1", "four-dns")
    running = []
    ask = lambda name, ns="lan", at="2001:db8:2::1": sh(f"dig +short +time=2 +tries=1 @{at} {name} AAAA", ns, check=False).stdout.strip()
    try:
        commit(f)
        open(f"{tmp}/tayga.conf", "w").write(generated("tayga.conf"))
        open(f"{tmp}/dns64.conf", "w").write(generated("dns64.conf"))
        sh(f"tayga --mktun --config {tmp}/tayga.conf", "fw")
        sh("ip link set nat64 up", "fw")
        for r in ("2001:db8:64::/96", "198.18.0.0/16", "fd6e:6766:6464::1/128"):
            sh(f"ip route add {r} dev nat64", "fw")
        running += [spawn(["tayga", "--nodetach", "-d", "--config", f"{tmp}/tayga.conf"], "fw", "tayga"),
                    spawn(["unbound", "-d", "-p", "-c", f"{tmp}/dns64.conf"], "fw", "dns64"),
                    dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq")]
        want = str(ipaddress.ip_address(four("203.0.113.1")))
        wait(lambda: ask("four.example") == want, "the name of a server with only IPv4")
        assert ask("both.example") == "2001:db8:1::1", "a server with IPv6 is translated"
        assert ask("four.example", "guest", "192.168.20.1") == "", "a network with IPv4 gets translated names"
        wait(lambda: seen_as("lan", want, 80) == "203.0.113.2", "translated traffic")
        assert pings("lan", want)
        assert reaches("lan", four("198.51.100.8")) and not reaches("lan", four("198.51.100.7")), "the policy about an IPv4 address"
        assert not reaches("lan", four("192.168.20.10")), "a way around the policies between zones"
        # Not with ping: the standard for this translation leaves out ICMP in fragments.
        assert sh(f"sh -c 'head -c 300000 /dev/zero | nc -N -w 3 {want} 80'", "lan", check=False).returncode == 0, "large packets do not fit"
    finally:
        for p in running + [server]:
            p.terminate(); p.wait()
        sh("ip link del nat64", "fw", check=False)
        commit(lambda c: (c.clear(), c.update(json.loads(json.dumps(plain)))))


def t_dslite():
    "IPv4 goes over a provider that has only IPv6"
    def f(c):
        c["interfaces"].append({"name": "four0", "type": "dslite", "mode": "none", "tunnel": {"remote": "2001:db8:1::1"}})
        next(z for z in c["zones"] if z["name"] == "outside")["interfaces"].append("four0")
    sh("ip -6 tunnel add aftr mode ipip6 local 2001:db8:1::1 remote 2001:db8:1::2 encaplimit none", "wan")
    sh("ip addr add 192.0.0.1/29 dev aftr", "wan")
    sh("ip link set aftr up", "wan")
    try:
        commit(f)
        wait(lambda: "192.0.0.2" in sh("ip addr show four0", "fw", check=False).stdout, "the tunnel", 20)
        assert seen_as("lan", "198.51.100.7", 80) == "203.0.113.2", "the other way to the internet does not go first"
        sh("ip route del default via 203.0.113.1", "fw")
        wait(lambda: seen_as("lan", "198.51.100.7", 80) == "192.0.0.2", "traffic")
        assert sh("sh -c 'head -c 300000 /dev/zero | nc -N -w 3 198.51.100.7 80'", "lan", check=False).returncode == 0, "large packets do not fit"
        assert not reaches("wan", "192.0.0.2", 4443)
    finally:
        sh("ip route replace default via 203.0.113.1", "fw", check=False)
        commit(lambda c: (c.clear(), c.update(json.loads(json.dumps(plain)))))
        sh("ip link del aftr", "wan", check=False)
    wait(lambda: "four0" not in sh("ip -br link", "fw").stdout, "the end of the tunnel", 15)


def undo():
    commit(lambda c: (c.clear(), c.update(json.loads(json.dumps(plain)))))


def t_6rd():
    "IPv6 goes over a provider that has only IPv4 and gives a prefix with it (6rd)"
    def f(c):
        c["interfaces"].append({"name": "six0", "type": "6rd", "mode": "none", "tunnel": {"remote": "203.0.113.1"}, "providerRule": {"ipv6Prefix": "2001:db8:6d00::/40", "ipv4Prefix": "203.0.113.0/24"}})
        next(z for z in c["zones"] if z["name"] == "outside")["interfaces"].append("six0")
        next(i for i in c["interfaces"] if i["name"] == "lan0")["prefixFrom"] = "six0"
    for x in ("ip tunnel add relay mode sit local 203.0.113.1 ttl 64", "ip tunnel 6rd dev relay 6rd-prefix 2001:db8:6d00::/40 6rd-relay_prefix 203.0.113.0/24", "ip link set relay up",
              "ip -6 route add 2001:db8:6d00::/40 dev relay", "ip addr add 2001:db8:f6::1/128 dev lo"):
        sh(x, "wan")
    sh("ip addr add 2001:db8:6d02::10/64 dev trunk", "lan")
    try:
        commit(f)
        wait(lambda: "2001:db8:6d02::1/64" in sh("ip addr show lan0", "fw").stdout, "the part of the prefix", 20)
        seen = lambda: sh("nc -s 2001:db8:6d02::10 -w 2 2001:db8:f6::1 80", "lan", check=False).stdout.strip()
        wait(lambda: seen() == "2001:db8:6d02::10", "traffic")
        assert sh("sh -c 'head -c 300000 /dev/zero | nc -N -s 2001:db8:6d02::10 -w 3 2001:db8:f6::1 80'", "lan", check=False).returncode == 0, "large packets do not fit"
        assert not reaches("wan", "2001:db8:6d02::10"), "open from outside"
    finally:
        undo()
        for ns, x in (("lan", "ip addr del 2001:db8:6d02::10/64 dev trunk"), ("wan", "ip link del relay"), ("wan", "ip addr del 2001:db8:f6::1/128 dev lo")):
            sh(x, ns, check=False)
    wait(lambda: "six0" not in sh("ip -br link", "fw").stdout and "2001:db8:6d02" not in sh("ip addr show lan0", "fw").stdout, "the end of the tunnel", 15)


PORTS = """
import socketserver
class H(socketserver.BaseRequestHandler):
    def handle(self): self.request.sendall(("%s %d" % (self.client_address[0].replace("::ffff:", ""), self.client_address[1])).encode())
class S(socketserver.ThreadingTCPServer): address_family = 10; allow_reuse_address = True; daemon_threads = True
S(("::", 8099), H).serve_forever()
"""
CUSTOMER = "2001:db8:1:0:0:c000:205:0"


def shared_address(kind, remote, ready=lambda: None):
    """Checks a MAP interface. The rule gives the firewall 192.0.2.5 with the ports of customer 0."""
    def f(c):
        c["interfaces"].append({"name": "four0", "type": kind, "mode": "none", "tunnel": {"remote": remote},
                                "providerRule": {"ipv6Prefix": "2001:db8:1::/48", "ipv4Prefix": "192.0.2.5/32", "eaLength": 8}})
        next(z for z in c["zones"] if z["name"] == "outside")["interfaces"].append("four0")
    server = spawn([sys.executable, "-c", PORTS], "wan", "ports")
    try:
        commit(f)
        wait(lambda: "192.0.2.5" in sh("ip addr show four0", "fw", check=False).stdout, "the interface", 20)
        ready()
        sh("ip route del default via 203.0.113.1", "fw")
        seen = lambda: seen_as("lan", "198.51.100.7", 8099).split()
        wait(seen, "traffic")
        for _ in range(12):
            a, port = seen()
            assert a == "192.0.2.5" and int(port) >= 1024 and int(port) >> 2 & 0xff == 0, f"{a} port {port} belongs to another customer"
        assert pings("lan", "198.51.100.7"), "ping"
        assert sh("sh -c 'head -c 300000 /dev/zero | nc -N -w 3 198.51.100.7 80'", "lan", check=False).returncode == 0, "large packets do not fit"
        assert not reaches("wan", "192.0.2.5", 4443), "open from outside"
    finally:
        sh("ip route replace default via 203.0.113.1", "fw", check=False)
        undo()
        server.terminate(); server.wait()
    wait(lambda: "four0" not in sh("ip -br link", "fw").stdout and "c000:205" not in sh("ip -6 addr", "fw").stdout, "the end of the interface", 15)
    wait(lambda: "ngfw_carrier" not in sh("nft list tables", "fw").stdout, "the end of its rules", 5)


def t_map_e():
    "IPv4 goes over IPv6 with an address that several customers share (MAP-E)"
    for x in (f"ip -6 tunnel add relay mode ipip6 local 2001:db8:1::1 remote {CUSTOMER} encaplimit none", "ip link set relay up", "ip route add 192.0.2.5/32 dev relay"):
        sh(x, "wan")
    try:
        shared_address("map-e", "2001:db8:1::1")
    finally:
        sh("ip link del relay", "wan", check=False)


def t_map_t():
    "IPv4 is translated for a provider with only IPv6, with a shared address (MAP-T)"
    running = []
    def tayga(ns, conf):
        running.append(spawn(["tayga", "--nodetach", "-d", "--config", conf], ns, f"tayga-{ns}"))
    # The provider translates back with the same program.
    open(f"{tmp}/relay.conf", "w").write(f"tun-device relay\nipv4-addr 192.0.0.9\nipv6-addr fd00:9::1\nprefix 2001:db8:6b::/64\nmap 192.0.2.5 {CUSTOMER}\n")
    for x in ("ip tuntap add dev relay mode tun", "ip link set relay up", "ip route add 192.0.2.5/32 dev relay", "ip -6 route add 2001:db8:6b::/64 dev relay", f"ip -6 route add {CUSTOMER}/128 via 2001:db8:1::2"):
        sh(x, "wan")
    sh("sysctl -qw net.ipv6.conf.all.forwarding=1", "wan")
    sh("ip -6 route add 2001:db8:6b::/64 via 2001:db8:1::1", "fw")
    try:
        tayga("wan", f"{tmp}/relay.conf")
        shared_address("map-t", "2001:db8:6b::/64", lambda: tayga("fw", f"{tmp}/run/map-t.conf"))
    finally:
        for p in running:
            p.terminate(); p.wait()
        sh("sysctl -qw net.ipv6.conf.all.forwarding=0", "wan")
        sh("ip -6 route del 2001:db8:6b::/64", "fw", check=False)
        sh(f"ip -6 route del {CUSTOMER}/128", "wan", check=False)
        sh("ip link del relay", "wan", check=False)


def t_dhcpv6_relay():
    "a DHCPv6 server in another network gives a device its address"
    def f(c):
        next(i for i in c["interfaces"] if i["name"] == "guest20")["addresses"].append("2001:db8:20::1/64")
        c["dhcp"] = [d for d in c["dhcp"] if d["interface"] != "guest20"]
        c["dhcpRelay"] = [{"interface": "guest20", "servers": ["2001:db8:2::10"]}]
    sh("ip addr add 2001:db8:20::1/64 dev guest20", "fw")
    running = []
    try:
        commit(f)
        running.append(dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq"))
        running.append(dnsmasq("lan", "port=0\nbind-interfaces\ninterface=trunk\ndhcp-range=2001:db8:20::77,2001:db8:20::77,64,5m\ndhcp-leasefile=/var/lib/kvguard/other6", "dhcp-server"))
        time.sleep(1)
        r = subprocess.run(["ip", "netns", "exec", "guest", "timeout", "20", "dhclient", "-6", "-1", "-v", "-sf", "/bin/true", "-lf", f"{tmp}/relay6.leases", "-pf", f"{tmp}/relay6.pid", "v20"], capture_output=True, text=True)
        sh(f"kill $(cat {tmp}/relay6.pid)", check=False)
        got = open(f"{tmp}/relay6.leases").read()
        assert "iaaddr 2001:db8:20::77" in got, got + r.stderr[-600:]
    finally:
        for p in running:
            p.terminate(); p.wait()
        undo()
        sh("ip addr del 2001:db8:20::1/64 dev guest20", "fw", check=False)


def t_television6():
    "IPv6 multicast reaches a receiver that asks for it, when a policy allows it"
    def f(c):
        c["igmpProxy"] = {"upstream": "wan0", "downstream": ["lan0"], "ipv6": True}
        c["addresses"].append({"name": "television6", "type": "static", "values": ["ff3e::8000:0/112"]})
        c["policies"].append({"name": "television6", "from": "outside", "to": "inside", "destinations": ["television6"], "action": "allow"})
    send = ("import socket,time\ns=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)\ns.setsockopt(41,18,8);s.setsockopt(41,17,socket.if_nametoindex('eth0'));s.bind(('2001:db8:1::1',0))\n"
            "while 1:\n for g in ('ff3e::8000:5','ff3e::9000:5'): s.sendto(b'tv',(g,5000))\n time.sleep(.1)")
    tv = spawn([sys.executable, "-c", send], "wan", "tv")
    def watch(group, source=None):
        code = ("import socket,struct,sys\ns=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.bind(('::',5000));s.settimeout(5);i=socket.if_nametoindex('trunk')\n"
                "a=lambda x: struct.pack('@HHI',10,0,0)+socket.inet_pton(10,x)+bytes(104)\n"
                "s.setsockopt(41,46,struct.pack('@II',i,0)+a(sys.argv[1])+a(sys.argv[2])) if sys.argv[2:] else s.setsockopt(41,42,struct.pack('@II',i,0)+a(sys.argv[1]))\n"
                "print(s.recv(9).decode())")
        return subprocess.run(["ip", "netns", "exec", "lan", sys.executable, "-c", code, group] + ([source] if source else []), capture_output=True, text=True).stdout.strip()
    # The kernel also keeps a route to nowhere for a sender that nobody wants.
    routes = lambda: "".join(l for l in sh("ip -6 mroute", "fw").stdout.splitlines(True) if "lan0" in l)
    try:
        commit(f)
        time.sleep(2)
        assert watch("ff3e::8000:5") == "tv", routes() or "no multicast route"
        wait(lambda: "ff3e::8000:5" not in routes(), "the end after the receiver left", 20)
        assert watch("ff3e::8000:5", "2001:db8:1::1") == "tv", "from one sender"
        assert watch("ff3e::8000:5", "2001:db8:1::9") == "", "from another sender"
        assert watch("ff3e::9000:5") == "", "a group that no policy allows"
    finally:
        tv.terminate(); tv.wait()
        undo()


def t_dhcpv6():
    "a device gets the IPv6 address that is set for it"
    mac = sh("cat /sys/class/net/trunk/address", "lan").stdout.strip()
    def f(c):
        d = next(d for d in c["dhcp"] if d["interface"] == "lan0")
        d.update(ipv6="both", reservations=[{"name": "nas-six", "mac": mac, "address": "192.168.1.77", "hostPart": "::77"}])
    p = None
    try:
        commit(f)
        p = dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq")
        time.sleep(1)
        r = subprocess.run(["ip", "netns", "exec", "lan", "timeout", "20", "dhclient", "-6", "-1", "-v", "-sf", "/bin/true", "-lf", f"{tmp}/dhclient6.leases", "-pf", f"{tmp}/dhclient6.pid", "trunk"], capture_output=True, text=True)
        sh(f"kill $(cat {tmp}/dhclient6.pid)", check=False)
        got = open(f"{tmp}/dhclient6.leases").read()
        assert "iaaddr 2001:db8:2::77" in got, got + r.stderr[-600:]
    finally:
        if p:
            p.terminate(); p.wait()
        commit(lambda c: (c.clear(), c.update(json.loads(json.dumps(plain)))))


DHCP_CLIENT = r"""
import socket, struct, sys
kind, dev, *more = sys.argv[1:]
mac = bytes.fromhex(open(f'/sys/class/net/{dev}/address').read().strip().replace(':', ''))
def show(raw, size):
    i = 0
    while i < len(raw) and raw[i] != (255 if size == 1 else -1):
        if size == 1:
            if raw[i] == 0: i += 1; continue
            code, n, at = raw[i], raw[i + 1], i + 2
        else:
            (code, n), at = struct.unpack('!HH', raw[i:i + 4]), i + 4
        print(code, raw[at:at + n].hex()); i = at + n
if kind == '4':  # more: processor architecture, vendor class, user class
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode()); s.bind(('', 68)); s.settimeout(8)
    asks = bytes([1, 3, 6, 15, 42, 43, 66, 67, 119, 121])
    o = b'\x35\x01\x01' + bytes([55, len(asks)]) + asks
    if more: o += b'\x5d\x02' + struct.pack('!H', int(more[0])) + bytes([60, len(more[1])]) + more[1].encode()
    if len(more) > 2: o += bytes([77, len(more[2])]) + more[2].encode()
    s.sendto(struct.pack('!BBBBIHH16x16s192x', 1, 1, 6, 0, 7, 0, 0x8000, mac) + b'\x63\x82\x53\x63' + o + b'\xff', ('255.255.255.255', 67))
    b = s.recv(2000)
    print('address', socket.inet_ntoa(b[16:20])); print('server', socket.inet_ntoa(b[20:24])); show(b[240:], 1)
elif kind == '6':
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); i = socket.if_nametoindex(dev)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('::', 546)); s.settimeout(8)
    asks = struct.pack('!7H', 23, 24, 31, 42, 56, 59, 200)
    s.sendto(b'\x0b\x00\x00\x07' + struct.pack('!HHHH', 1, 10, 3, 1) + mac + struct.pack('!HH', 6, len(asks)) + asks, ('ff02::1:2', 547, 0, i))
    show(s.recv(2000)[4:], 2)
else:  # a file with TFTP
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    s.sendto(b'\0\1' + more[1].encode() + b'\0octet\0', (more[0], 69))
    b, who = s.recvfrom(600); s.sendto(b'\0\4' + b[2:4], who)
    print(b[1], b[4:].decode())
"""


def t_dhcp_options():
    "devices get the DHCP options of their network and their own, and boot from the TFTP server of the firewall"
    def ask(ns, *args):
        r = sh(f"{sys.executable} -c {shlex.quote(DHCP_CLIENT)} {' '.join(args)}", ns, check=False)
        return dict(l.split(" ", 1) for l in r.stdout.strip().splitlines()) or r.stderr[-300:]
    mac = sh("cat /sys/class/net/v20/address", "guest").stdout.strip()
    text = lambda s: s.encode().hex()
    four = lambda *l: "".join(bytes(map(int, a.split("."))).hex() for a in l)
    def f(c):
        next(z for z in c["zones"] if "lan0" in z["interfaces"])["access"] = ["dns", "ntp", "ssh", "https", "ping"]
        c["dhcp"] = [
            {"interface": "lan0", "start": "192.168.1.100", "end": "192.168.1.150", "gateway": "192.168.1.3", "dnsServers": ["firewall", "9.9.9.9"], "ntpServers": ["firewall", "2001:db8::5"], "domain": "lab.example",
             "boot": {"bios": "undionly.kpxe", "uefi": "boot/ipxe.efi", "httpUrl": "http://192.168.1.9/ipxe.efi", "ipxe": "http://192.168.1.9/menu.ipxe"},
             "options": [{"code": "tftp-server", "value": "http://prov.example/p/boot?a=1,b"}, {"code": "unifi-controller", "value": "", "addresses": ["192.168.1.9"]},
                         {"code": "domain-search", "value": "lab.example, example.com"}, {"code": "static-routes", "value": "10.20.0.0/16 via 192.168.1.2"},
                         {"code": "224", "type": "text", "value": "1.2.3.4", "always": True}, {"code": "timezone", "value": "Europe/Brussels"}, {"code": "v6-200", "type": "hex", "value": "0102"}]},
            {"interface": "guest20", "start": "192.168.20.100", "end": "192.168.20.150", "gateway": "none",
             "options": [{"code": "66", "value": "one"}], "reservations": [{"name": "phone", "mac": mac, "address": "192.168.20.44", "options": [
                 {"code": "router", "value": "", "addresses": ["192.168.20.7"]}, {"code": "tftp-server", "value": "two"}, {"code": "dns-servers", "value": "", "addresses": ["9.9.9.9"]}]}]}]
    files = f"{tmp}/root/var/lib/kvguard-tftp"
    p = None
    try:
        commit(f)
        os.makedirs(f"{files}/boot", exist_ok=True)
        open(f"{files}/boot/ipxe.efi", "w").write("firmware")
        p = dnsmasq("fw", generated("dnsmasq.conf").replace("=/var/lib/kvguard-tftp", f"={files}"), "dnsmasq")
        time.sleep(1)
        got = ask("lan", "4", "trunk")
        for code, want in {"3": four("192.168.1.3"), "6": four("192.168.1.1", "9.9.9.9"), "42": four("192.168.1.1"), "15": text("lab.example"), "66": text("http://prov.example/p/boot?a=1,b"), "43": "0104" + four("192.168.1.9"),
                           "121": "00" + four("192.168.1.3") + "100a14" + four("192.168.1.2"), "224": text("1.2.3.4")}.items():
            assert got.get(code, "").removesuffix("00" if code == "66" else "-") == want, (code, got)
        assert "67" not in got and got["119"].startswith("036c6162076578616d706c6500"), got
        for args, name, server in ((("0", "PXEClient"), "undionly.kpxe", "192.168.1.1"), (("7", "PXEClient"), "boot/ipxe.efi", "192.168.1.1"), (("16", "HTTPClient"), "http://192.168.1.9/ipxe.efi", ""), (("7", "PXEClient", "iPXE"), "http://192.168.1.9/menu.ipxe", "")):
            got = ask("lan", "4", "trunk", *args)
            assert bytes.fromhex(got["67"]).strip(b"\0").decode() == name and (not server or got["server"] == server), (args, got)
            assert args[1] != "HTTPClient" or got["60"] == text("HTTPClient"), got
        got = ask("guest", "4", "v20")
        assert got["address"] == "192.168.20.44" and got["3"] == four("192.168.20.7") and got["6"] == four("9.9.9.9") and bytes.fromhex(got["66"]).strip(b"\0") == b"two", got
        sh("ip link set v20 address 02:00:00:00:20:99", "guest")
        got = ask("guest", "4", "v20")
        assert got["address"] != "192.168.20.44" and "3" not in got and bytes.fromhex(got["66"]).strip(b"\0") == b"one", got
        got = ask("lan", "6", "trunk")
        own = ipaddress.ip_address("2001:db8:2::1").packed.hex()
        other = ipaddress.ip_address("2001:db8::5").packed.hex()
        assert got["23"] == own and got["31"] == own + other and own in got["56"] and other in got["56"] and got["42"] == text("Europe/Brussels") and got["200"] == "0102" and got["24"].startswith("036c6162"), got
        assert ask("lan", "tftp", "trunk", "192.168.1.1", "boot/ipxe.efi") == {"3": "firmware"}
        assert "5" in ask("lan", "tftp", "trunk", "192.168.1.1", "../../../../etc/passwd"), "a file outside of the directory"
        assert "timed out" in ask("guest", "tftp", "v20", "192.168.20.1", "boot/ipxe.efi"), "TFTP where nothing needs it"
    finally:
        sh(f"ip link set v20 address {mac}", "guest", check=False)
        if p:
            p.terminate(); p.wait()
        commit(lambda c: (c.clear(), c.update(json.loads(json.dumps(plain)))))


def t_own_dns():
    "the firewall itself can ask other DNS servers than the network, and still finds local names"
    other = dnsmasq("wan", "no-resolv\nbind-interfaces\nlisten-address=203.0.113.1\nno-hosts\naddress=/who.example/9.9.9.1", "for-network")
    sh("ip addr add 203.0.113.53/32 dev lo", "wan")
    mine = dnsmasq("wan", "no-resolv\nbind-interfaces\nlisten-address=203.0.113.53\nno-hosts\naddress=/who.example/9.9.9.2", "for-firewall")
    ask = lambda n, at="127.0.0.2", ns="fw", kind="A": sh(f"dig +short +time=2 +tries=1 @{at} {n} {kind}", ns, check=False).stdout.strip()
    running = []
    def f(c):
        c["dns"].pop("encryptedForwarders", None)
        c["dns"].update(forwarders=["203.0.113.1"], hosts=[{"name": "nas", "address": "192.168.1.10", "ipv6": "fd00::10"}, {"name": "*.app.example", "address": "192.168.1.20"}])
        c["system"]["dnsServers"] = ["203.0.113.53"]
    try:
        commit(f)
        running = [dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq"), dnsmasq("fw", generated("own-dns.conf"), "own-dns")]
        wait(lambda: ask("who.example") == "9.9.9.2", "the servers of the firewall")
        assert ask("who.example", "192.168.1.1", "lan") == "9.9.9.1", "devices get the answers for the firewall"
        for at, ns in (("127.0.0.2", "fw"), ("192.168.1.1", "lan")):
            for name, kind, want in (("nas.home.arpa", "A", "192.168.1.10"), ("nas", "A", "192.168.1.10"), ("nas.home.arpa", "AAAA", "fd00::10"), ("x.app.example", "A", "192.168.1.20"), ("x.app.example", "AAAA", "")):
                assert ask(name, at, ns, kind) == want, (at, name, kind, ask(name, at, ns, kind))
        assert not reaches("lan", "127.0.0.2", 53)
        commit(lambda c: c["system"].pop("dnsServers"))
        assert not os.path.exists(f"{tmp}/root/etc/kvguard/generated/own-dns.conf")
    finally:
        for p in running + [other, mine]:
            p.terminate(); p.wait()


def start_filter(state):
    """Starts the DNS filter: Nexora if it is next to kvguardd, or else a stand-in."""
    if not os.path.exists(f"{bins}/nexora-engine"):
        return [spawn([sys.executable, os.path.dirname(os.path.abspath(__file__)) + "/filter.py", state], "fw", "filter")]
    for d in (tmp, f"{tmp}/root", f"{tmp}/root/var", f"{tmp}/root/var/lib"):
        os.chmod(d, 0o755)  # these do not run as root
    pg = "/usr/lib/postgresql/" + sorted(os.listdir("/usr/lib/postgresql"))[-1] + "/bin"
    # The database wants its user to have a name.
    open(f"{tmp}/passwd", "w").write(open("/etc/passwd").read() + "nexora:x:65532:65532::/:/bin/false\n")
    own = ["unshare", "-m", "sh", "-c", f'mount --bind {tmp}/passwd /etc/passwd && exec setpriv --reuid=65532 --regid=65532 --clear-groups "$@"', "sh"]
    run, db = f"{state}/manager/run", f"{state}/manager/db"
    if not os.path.exists(db):
        subprocess.run(own + [f"{pg}/initdb", "-D", db, "-U", "nexora", "-A", "trust", "--locale=C.UTF-8", "-E", "UTF8"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(own + [f"{pg}/postgres", "--single", "-D", db, "postgres"], input=b"create database nexora\n", check=True, capture_output=True)
        subprocess.run(own + ["mkdir", run], check=True)
    out = [spawn(own + [f"{pg}/postgres", "-D", db, "-c", "listen_addresses=", "-c", f"unix_socket_directories={run}"], "fw", "postgres")]
    wait(lambda: os.path.exists(f"{run}/.s.PGSQL.5432"), "the database", 60)
    subprocess.run(own + [f"{bins}/nexora-mgmt", "ca", "init", "--if-missing", "--out", f"{state}/manager/ca"], check=True, capture_output=True)
    env = {"DATABASE_URL": f"postgres://nexora@/nexora?host={run}", "CA_CERT_FILE": f"{state}/manager/ca/ca.crt", "CA_KEY_FILE": f"{state}/manager/ca/ca.key",
           "HTTP_LISTEN": "127.0.0.1:5302", "GRPC_LISTEN": "127.0.0.1:5303", "GRPC_SERVER_NAMES": "127.0.0.1", "PUBLIC_URL": "https://firewall/dns-filter/",
           "PROXY_AUTH_PUBLIC_KEY_FILE": f"{state}/keys/proxy.pub", "KEK_FILE": f"{state}/manager/secret.key"}
    out.append(spawn(["env"] + [f"NEXORA_{k}={v}" for k, v in env.items()] + own + [f"{bins}/nexora-mgmt", "serve"], "fw", "nexora-mgmt"))
    wait(lambda: os.path.exists(f"{state}/engine/join-token"), "the token of the engine", 90)
    conf = open(f"{tmp}/root/etc/kvguard/generated/dns-engine.toml").read().replace("/var/lib/kvguard-dns", state)
    open(f"{tmp}/dns-engine.toml", "w").write(conf)
    return out + [spawn([f"{bins}/nexora-engine", "--config", f"{tmp}/dns-engine.toml"], "fw", "nexora-engine")]


def t_dns_filter():
    "DNS is filtered, a change in the screens of the filter is saved, and names still work without it"
    d = tempfile.mkdtemp(dir=tmp)
    os.chmod(d, 0o755)
    open(d + "/list.txt", "w").write("ads.example\ntracker.example\n")
    running = [spawn([sys.executable, "-m", "http.server", "8055", "-d", d], "fw", "list")]
    wait(lambda: reaches("fw", "127.0.0.1", 8055), "the web server", 30)
    running.append(spawn(["dnsmasq", "-k", "-C", "/dev/null", "--no-resolv", "--no-hosts", "--user=root", "--pid-file=", "--listen-address=203.0.113.1", "--bind-interfaces",
                          "--address=/ads.example/9.9.9.1", "--address=/shop.example/9.9.9.2", "--address=/tracker.example/9.9.9.3", "--address=/cdn.example/9.9.9.4", "--server=/tunnel.example/203.0.113.1#5399", "--local=/com/"], "wan", "dns-outside"))
    def ask(n, ns="lan", at="192.168.1.1"):
        r = sh(f"dig +short +time=2 +tries=1 @{at} {n}", ns, check=False)
        return "" if r.returncode else r.stdout.strip()
    status = lambda: api("GET", "/status/dns-filter")
    state = f"{tmp}/root/var/lib/kvguard-dns"
    def f(c):
        c["dns"].pop("encryptedForwarders", None)  # from another test, whose server is gone
        c["dns"]["forwarders"] = ["203.0.113.1"]
        c["dnsFilter"] = {"enabled": True, "lists": [{"name": "Test list", "kind": "block", "url": "http://127.0.0.1:8055/list.txt"}]}
    def screen(method, path, body=None):
        c = Unix("kvguard")
        c.request(method, "/dns-filter" + path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json", "Cookie": "__Host-ngfw=secret"})
        r = c.getresponse()
        return r.status, r.headers, r.read().decode()
    def allow(*domains):
        code, _, got = screen("GET", "/api/v1/allowlist")
        assert code == 200, got
        code, _, got = screen("PUT", "/api/v1/allowlist", {"domains": domains, "revision": json.loads(got)["revision"]})
        return code
    config = lambda: api("GET", "/config/running")["dnsFilter"]
    mac = sh("cat /sys/class/net/trunk/address", "lan").stdout.strip()
    latest = lambda: api("GET", "/config/history")[0]
    try:
        commit(f)
        conf = open(f"{tmp}/root/etc/kvguard/generated/dnsmasq.conf").read().replace("/var/lib/kvguard/", f"{tmp}/").replace("=/etc/kvguard/", f"={tmp}/root/etc/kvguard/").replace("/var/lib/kvguard-dns/", f"{state}/")
        open(f"{tmp}/dnsmasq-filter.conf", "w").write(conf + "user=root\n")
        names = spawn(["dnsmasq", "-k", f"--conf-file={tmp}/dnsmasq-filter.conf", f"--pid-file={tmp}/dnsmasq.pid", "--log-facility=-"], "fw", "dnsmasq")
        running.append(names)
        wait(lambda: ask("ads.example") == "9.9.9.1", "answers before the filter runs", 20)
        assert not status()["filtering"]
        wait(lambda: os.path.exists(f"{state}/keys/proxy.pub"), "the key of the firewall")
        filters = start_filter(state)
        running += filters
        wait(lambda: status()["filtering"] and status()["settled"], "the filter", 120)
        wait(lambda: ask("ads.example") == "0.0.0.0", "the list", 60)
        assert ask("shop.example") == "9.9.9.2" and ask("nas.home.arpa") == "192.168.1.10"
        assert ask("ads.example", "guest", "192.168.20.1") == "0.0.0.0"
        # Two addresses at one port, and the first is not the one that answers go out from.
        for x in ("del 192.168.20.1/24", "add 192.168.20.9/32", "add 192.168.20.1/24"):
            sh(f"ip addr {x} dev guest20", "fw")
        try:
            assert (ask("ads.example", "guest", "192.168.20.1"), ask("ads.example", "guest", "192.168.20.9")) == ("0.0.0.0", "0.0.0.0")
        finally:
            sh("ip addr del 192.168.20.9/32 dev guest20", "fw")
        assert sh("dig +time=1 +tries=1 -p 5300 @192.168.1.1 shop.example", "lan", check=False).returncode, "the filter answers on its own port"
        # Policies to the firewall still count, and a group sees its own devices.
        def g(c):
            c["services"].append({"name": "names", "protocol": "udp", "ports": ["53"]})
            c["policies"].insert(0, {"name": "no-names", "from": "guest", "to": "firewall", "services": ["names"], "action": "deny"})
            c["dnsFilter"]["groups"] = [{"name": "One device", "networks": ["192.168.1.10"]}]
        commit(g)
        assert ask("shop.example", "guest", "192.168.20.1") == "", "a policy against DNS does not count with the filter"
        wait(lambda: ask("ads.example") == "9.9.9.1", "the group", 20)
        def h(c):
            c["policies"] = [p for p in c["policies"] if p["name"] != "no-names"]
            c["services"] = [s for s in c["services"] if s["name"] != "names"]
            c["dnsFilter"]["groups"] = None
        commit(h)
        wait(lambda: ask("ads.example") == "0.0.0.0", "the group to go", 20)

        # Our pages: what was asked, and how the lists are.
        def noted():
            q = api("GET", "/status/dns-filter/questions?name=ads.example&result=blocked&range=hour")["questions"]
            return q and q[0]["device"] == "192.168.1.10" and q[0]["name"] == "ads.example"
        wait(noted, "the blocked question", 30)
        wait(lambda: api("GET", "/status/dns-filter/activity?range=hour")["totalBlocked"] > 0, "the count of questions", 90)
        lists = api("GET", "/status/dns-filter/lists")["lists"]
        assert lists and all(l["used"] and l["entries"] for l in lists), lists
        api("POST", f"/status/dns-filter/lists/{urllib.parse.quote(lists[0]['name'])}/refresh")

        # The screens of Nexora: no sign-in, no cookie of ours, and only what the configuration has.
        code, head, page = screen("GET", "/")
        assert code == 200 and "<title>" in page and "frame-ancestors 'self'" in head["Content-Security-Policy"], (code, page[:200])
        assert screen("POST", "/api/v1/api-tokens", {})[0] == 403 and screen("POST", "/api/v1/users", {})[0] == 403
        edit(lambda c: c["system"].update(hostname="unfinished"))
        before = latest()["version"]
        assert allow("ads.example") == 200
        assert config()["allow"] == ["ads.example"] and latest()["version"] == before + 1, (config(), latest())
        assert latest()["user"] == "root" and api("GET", "/config/running")["system"]["hostname"] != "unfinished"
        draft = api("GET", "/config/draft")["config"]
        assert draft["system"]["hostname"] == "unfinished" and draft["dnsFilter"]["allow"] == ["ads.example"], "the draft lost something"
        wait(lambda: ask("ads.example") == "9.9.9.1", "the change", 20)
        api("DELETE", "/config/draft")
        # Going back also changes the filter.
        d = api("POST", "/config/draft/load", {"version": before})
        api("POST", "/config/commit", {"revision": d["revision"], "confirmMinutes": 1})
        wait(lambda: ask("ads.example") == "0.0.0.0", "the earlier version", 20)
        assert allow("shop.example") == 409, "changed while a commit waits"
        api("POST", "/config/confirm")

        # Every other setting of Nexora is saved too, and the firewall still answers what only it knows.
        def change(path, **new):
            code, _, got = screen("GET", "/api/v1" + path)
            assert code == 200, got
            code, _, got = screen("PUT", "/api/v1" + path, {**json.loads(got), **new})
            assert code == 200, (path, got)
        running.append(spawn(["dnsmasq", "-k", "-C", "/dev/null", "--no-resolv", "--no-hosts", "--user=root", "--pid-file=", "--listen-address=203.0.113.1", "--bind-interfaces", "--port=5391",
                              "--address=/shop.example/9.9.9.22", "--address=/nas.home.arpa/9.9.9.99", "--address=/corp.example/9.9.9.23"], "wan", "dns-second"))
        start_at = latest()["version"]
        code, _, got = screen("POST", "/api/v1/upstreams", {"name": "second", "protocol": "udp", "address": "203.0.113.1:5391", "timeout_ms": 2000, "enabled": True, "position": 1})
        assert code == 201, got
        first = next(u for u in json.loads(screen("GET", "/api/v1/upstreams")[2]) if u["name"] == "firewall")
        code, _, got = screen("DELETE", f"/api/v1/upstreams/{first['id']}?revision={first['revision']}")
        assert code < 300, got
        assert [u["name"] for u in config()["upstreams"]] == ["second"], config()
        wait(lambda: ask("shop.example") == "9.9.9.22", "the other server", 20)
        assert ask("nas.home.arpa") == "192.168.1.10" and ask("-x 192.168.1.10").startswith("nas"), ask("-x 192.168.1.10")
        code, _, got = screen("POST", "/api/v1/forward-zones", {"domain": "corp.example", "addresses": ["203.0.113.1:53"], "validate": False})
        assert code == 201, got
        change("/resolver-settings", cache_min_ttl=5)
        change("/dnssec/settings", validation=True)
        change("/resolution", qname_minimisation=False)
        change("/access-control", allow_cidrs=["192.168.1.0/24"])
        assert {o["name"]: o["value"] for o in config()["options"]} == {"resolver.cache_min_ttl": "5", "dnssec.validation": "true", "resolution.qname_minimisation": "false", "access_control.allow_cidrs": "192.168.1.0/24"}, config()
        assert [z["domain"] for z in config()["forwardZones"]] == ["corp.example"], config()
        time.sleep(5)
        assert status()["filtering"] and status()["settled"] and ask("ads.example") == "0.0.0.0" and ask("nas.home.arpa") == "192.168.1.10", status()
        d = api("POST", "/config/draft/load", {"version": start_at})
        api("POST", "/config/commit", {"revision": d["revision"]})
        wait(lambda: ask("shop.example") == "9.9.9.2", "going back", 20)

        # A real program that carries a network in DNS, next to a device that only asks a lot.
        finds = lambda: api("GET", "/status/dns-finds")
        held = lambda: api("GET", "/status/quarantine")["devices"]
        # The test of quarantine leaves the device cut off or just released, so this is another one.
        sh("ip link set trunk address 02:00:00:00:00:77", "lan")
        sh("ip neigh flush to 192.168.1.10", "fw")
        commit(lambda c: c["dnsFilter"].update(suspicious={"action": "block"}) or c.update(quarantine={"enabled": True, "zones": ["inside"], "reasons": ["dns"]}))
        for h in held(): api("DELETE", f"/status/quarantine/{h['id']}")
        ask(" ".join(f"img{i}.cdn.example" for i in range(150)), "guest", "192.168.20.1")
        running.append(spawn(["iodined", "-f", "-c", "-P", "secret", "-p", "5399", "-l", "203.0.113.1", "10.77.0.1/24", "tunnel.example"], "wan", "iodined"))
        client = spawn(["iodine", "-f", "-r", "-P", "secret", "192.168.1.1", "tunnel.example"], "lan", "iodine")
        running.append(client)
        wait(lambda: sh("ping -c 1 -W 1 10.77.0.1", "lan", check=False).returncode == 0, "the tunnel", 90)
        sh("ping -q -c 100 -i 0.05 -s 200 10.77.0.1", "lan", check=False)
        wait(finds, "the tunnel to be found", 60)
        found = finds()
        assert len(found) == 1 and found[0]["kind"] == "tunnel" and found[0]["domain"] == "tunnel.example" and found[0]["device"] == "192.168.1.10", found
        stopped = f"{state}/stopped.conf"  # it comes with the first domain
        wait(lambda: os.path.exists(stopped) and "tunnel.example" in open(stopped).read(), "the domain to be stopped")
        wait(held, "the quarantine")
        assert held()[0]["reason"] == "dns" and "192.168.1.10" in held()[0]["addresses"] and "tunnel.example" in held()[0]["text"], held()
        assert "attack" in [e["event"] for e in api("GET", "/status/alerts")]
        api("DELETE", f"/status/quarantine/{held()[0]['id']}")
        names.send_signal(signal.SIGHUP)  # systemd does it on a firewall
        header = lambda: sh("dig +time=2 +tries=1 @192.168.1.1 x.tunnel.example", "lan", check=False).stdout
        wait(lambda: "NXDOMAIN" in header(), "no answer for the tunnel", 20)
        assert sh("ping -c 3 -W 1 10.77.0.1", "lan", check=False).returncode, "the tunnel still works"
        assert ask("shop.example") == "9.9.9.2"
        client.kill(); client.wait()
        # Many random names that do not exist.
        ask(" ".join(hashlib.sha256(str(i).encode()).hexdigest()[:16] + ".com" for i in range(25)), "guest", "192.168.20.1")
        wait(lambda: any(f["kind"] == "random-names" and "domain" not in f for f in finds()), "the random names", 60)
        api("DELETE", "/status/dns-finds?device=192.168.1.10&domain=tunnel.example")
        assert "tunnel.example" not in open(f"{state}/stopped.conf").read()
        names.send_signal(signal.SIGHUP)
        wait(lambda: "NXDOMAIN" not in header(), "the domain to be answered again", 20)

        # A device that asks somebody else, first without and then with interception.
        assert ask("ads.example", at="203.0.113.1") == "9.9.9.1"
        commit(lambda c: c["dnsFilter"].update(intercept=True))
        assert ask("ads.example", at="203.0.113.1") == "0.0.0.0"
        # Names still work while the filter is down, and are filtered again after it.
        for p in filters: p.kill(); p.wait()
        wait(lambda: ask("ads.example") == "9.9.9.1", "answers without the filter", 15)
        assert not status()["filtering"] and ask("nas.home.arpa", at="203.0.113.1") == "192.168.1.10"
        # It also comes back from nothing, with the settings it had.
        for lost in ("manager/db", "manager/run"):
            shutil.rmtree(f"{state}/{lost}", ignore_errors=True)
        if os.path.exists(f"{state}/engine/join-token"):
            os.remove(f"{state}/engine/join-token")
        kept, at = config(), latest()["version"]
        filters = start_filter(state)
        running += filters
        wait(lambda: ask("ads.example") == "0.0.0.0", "the filter to return", 90)
        wait(lambda: status()["settled"], "the settings", 30)
        assert config() == kept and latest()["version"] == at, "the configuration changed because the filter lost its settings"
    finally:
        def undo(c):
            c["dnsFilter"] = c["quarantine"] = None
            c["policies"] = [p for p in c["policies"] if p["name"] != "no-names"]
            c["services"] = [s for s in c["services"] if s["name"] != "names"]
            c["dns"]["forwarders"] = ["9.9.9.9"]
        try:
            commit(undo)
        finally:
            for p in running: p.kill(); p.wait()
            sh(f"ip link set trunk address {mac}", "lan")
            sh("ip neigh flush to 192.168.1.10", "fw")
    assert status() == {"enabled": False, "filtering": False, "screens": False, "settled": False}, status()
    assert "dns_filter" not in sh("nft list ruleset", "fw").stdout


def t_dns_zones():
    "Zones, response policies and keys of the DNS filter are saved, and it gets them back after it lost everything"
    real = os.path.exists(f"{bins}/nexora-engine")
    state = f"{tmp}/root/var/lib/kvguard-dns"
    running = []
    def ask(n, kind="A"):
        r = sh(f"dig +short +time=2 +tries=1 @192.168.1.1 {n} {kind}", "lan", check=False)
        return "" if r.returncode else r.stdout.strip()
    def screen(method, path, body=None, want=(200, 201, 202, 204)):
        c = Unix("kvguard")
        c.request(method, "/dns-filter/api/v1" + path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
        r = c.getresponse()
        got = r.read().decode()
        assert r.status in want, (method, path, r.status, got)
        return json.loads(got) if got else None
    status = lambda: api("GET", "/status/dns-filter")
    hosted = lambda: {h["name"]: h for h in api("GET", "/config/running")["dnsFilter"].get("hosted") or []}
    latest = lambda: api("GET", "/config/history")[0]["version"]
    settled = lambda: status()["filtering"] and status()["settled"]
    soa = {"mname": "ns.house.example.", "rname": "admin.house.example."}
    try:
        def f(c):
            c["dns"].pop("encryptedForwarders", None)
            c["dns"]["forwarders"] = ["203.0.113.1"]
            c["dnsFilter"] = {"enabled": True, "hosted": [{"name": "zone/first.example", "settings": json.dumps({"kind": "primary", "default_ttl": 60, "soa": soa}),
                                                           "records": ["first.example. 60 NS ns.house.example.", "www.first.example. 60 A 10.9.9.1"]}]}
        commit(f)
        conf = open(f"{tmp}/root/etc/kvguard/generated/dnsmasq.conf").read().replace("/var/lib/kvguard/", f"{tmp}/").replace("=/etc/kvguard/", f"={tmp}/root/etc/kvguard/").replace("/var/lib/kvguard-dns/", f"{state}/")
        open(f"{tmp}/dnsmasq-filter.conf", "w").write(conf + "user=root\n")
        running.append(spawn(["dnsmasq", "-k", f"--conf-file={tmp}/dnsmasq-filter.conf", f"--pid-file={tmp}/dnsmasq.pid", "--log-facility=-"], "fw", "dnsmasq"))
        wait(lambda: os.path.exists(f"{state}/keys/proxy.pub"), "the key of the firewall")
        filters = start_filter(state)
        running += filters
        wait(settled, "the filter", 120)
        wait(lambda: ask("www.first.example") == "10.9.9.1", "a zone of the configuration", 60)
        assert "first.example" in [z["name"] for z in api("GET", "/status/dns-filter/zones")["zones"]]

        before = latest()
        zone = screen("POST", "/zones", {"name": "house.example.", "kind": "primary", "default_ttl": 60, "soa": soa, "nameservers": ["ns.house.example."]})["id"]
        screen("POST", f"/zones/{zone}/records", {"name": "www.house.example.", "type": "A", "ttl": 60, "data": "10.9.9.2"})
        wait(lambda: ask("www.house.example") == "10.9.9.2", "a zone of the screens", 30)
        assert "www.house.example. 60 A 10.9.9.2" in hosted()["zone/house.example"]["records"], hosted()
        for path in "/dns-config?include_secrets=true", "/users", "/api-tokens":
            screen("GET", path, want=(403,))
        if real:
            key = screen("POST", "/tsig-keys", {"name": "xfr.", "algorithm": "hmac-sha256"})["secret"]
            kept = hosted()["key/xfr"]
            assert key not in json.dumps(api("GET", "/config/running")) and kept["secret"], "the secret of a key can be read"
            assert key not in open(f"{tmp}/state/ngfw.conf").read(), "the secret is in the file as it is"
            rpz = screen("POST", "/rpz-zones", {"name": "mine.rpz.", "source_type": "file", "min_refresh_seconds": 60, "policy_override": "given"})
            screen("PUT", f"/rpz-zones/{rpz['id']}/file", {"revision": rpz["revision"], "content": "$TTL 60\n@ IN SOA a. b. 1 60 60 60 60\n@ IN NS a.\nbad.outside.example IN A 10.9.9.3\n"})
            screen("POST", "/dnssec/negative-trust-anchors", {"domain": "broken.example.", "reason": "test", "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))})
            z = screen("GET", f"/zones/{zone}")
            screen("PUT", f"/zones/{zone}/dnssec", {"enabled": True, "revision": z["revision"]})
            wait(lambda: ask("house.example", "DNSKEY"), "the signed zone", 60)
            wait(lambda: ask("bad.outside.example") == "10.9.9.3", "the response policy", 30)
            assert {"key/xfr", "rpz/mine.rpz", "no-validation/broken.example", "zone/house.example", "zone/first.example"} <= set(hosted()), hosted()
            assert "dnssec" in json.loads(hosted()["zone/house.example"]["settings"]), hosted()
            signed = {z["name"]: z for z in api("GET", "/status/dns-filter/zones")["zones"]}
            assert signed["house.example"]["ds"] and signed["house.example"]["keys"] and signed["mine.rpz"]["kind"] == "block-list", signed
            api("POST", "/status/dns-filter/zones/house.example/renew-key")
        after = latest()

        # Going back removes them, and going forward again brings them with their secrets.
        load = lambda v: api("POST", "/config/commit", {"revision": api("POST", "/config/draft/load", {"version": v})["revision"]})
        load(before)
        wait(lambda: ask("www.house.example") != "10.9.9.2", "the zone to go", 30)
        assert ask("www.first.example") == "10.9.9.1"
        load(after)
        wait(lambda: ask("www.house.example") == "10.9.9.2", "the zone to return", 30)

        # The filter loses all it had.
        for p in filters: p.kill(); p.wait()
        for lost in ("manager/db", "manager/run"):
            shutil.rmtree(f"{state}/{lost}", ignore_errors=True)
        if os.path.exists(f"{state}/engine/join-token"):
            os.remove(f"{state}/engine/join-token")
        kept, at = hosted(), latest()
        running += start_filter(state)
        wait(settled, "the filter to return", 120)
        wait(lambda: ask("www.house.example") == "10.9.9.2", "the zone after the loss", 60)
        assert hosted() == kept and latest() == at, "the configuration changed because the filter lost its zones"
        if real:
            wait(lambda: ask("bad.outside.example") == "10.9.9.3", "the response policy after the loss", 60)
    finally:
        def undo(c):
            c["dnsFilter"] = None
            c["dns"]["forwarders"] = ["9.9.9.9"]
        try:
            commit(undo)
        finally:
            for p in running: p.kill(); p.wait()


def start_ai(state, service="", trust=""):
    """Starts the AI gateway: Fast LLM Proxy if it is next to kvguardd, or else a
    stand-in. service is the address of api.anthropic.com, and trust the file
    with the authority of its certificate."""
    if not os.path.exists(f"{bins}/fastllm-proxy"):
        return [spawn([sys.executable, os.path.dirname(os.path.abspath(__file__)) + "/llm.py", f"{state}/secrets.json", service, trust], "fw", "llm")]
    for d in (tmp, f"{tmp}/root", f"{tmp}/root/var", f"{tmp}/root/var/lib"):
        os.chmod(d, 0o755)  # the database does not run as root
    pg = "/usr/lib/postgresql/" + sorted(os.listdir("/usr/lib/postgresql"))[-1] + "/bin"
    open(f"{tmp}/passwd", "w").write(open("/etc/passwd").read() + "fastllm:x:65532:65532::/:/bin/false\n")
    own = ["unshare", "-m", "sh", "-c", f'mount --bind {tmp}/passwd /etc/passwd && exec setpriv --reuid=65532 --regid=65532 --clear-groups "$@"', "sh"]
    run, db = f"{state}/state/run", f"{state}/state/database"
    if not os.path.exists(db):
        subprocess.run(own + [f"{pg}/initdb", "-D", db, "-U", "fastllm", "-A", "trust", "--locale=C.UTF-8", "-E", "UTF8"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(own + [f"{pg}/postgres", "--single", "-D", db, "postgres"], input=b"create database fastllm\n", check=True, capture_output=True)
        subprocess.run(own + ["mkdir", "-p", run], check=True)
    out = [spawn(own + [f"{pg}/postgres", "-D", db, "-c", "listen_addresses=", "-c", f"unix_socket_directories={run}"], "fw", "postgres-ai")]
    wait(lambda: os.path.exists(f"{run}/.s.PGSQL.5432"), "the database", 60)
    secrets = json.load(open(f"{state}/secrets.json"))
    env = {"DATABASE_URL": f"postgres://fastllm@localhost/fastllm?host={run}", "TRUSTED_CALLER_SECRET": secrets["caller"], "ENCRYPTION_KEY": secrets["key"],
           "PROXY_TOKEN": secrets["token"], "SSRF_ACCEPT": "203.0.113.1"}
    if trust:
        env["CA_BUNDLE"] = trust
    return out + [spawn(["env"] + [f"FASTLLM_{k}={v}" for k, v in env.items()] + own + [f"{bins}/fastllm-proxy", "--role", "all", "--host", "127.0.0.1", "--port", "5304", "--admin-port", "5305"], "fw", "fastllm")]


def t_ai_gateway():
    "programs reach AI services through the gateway, each person with their own models and limits, and nobody sees the key"
    code = """
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self): self.reply({"object": "list", "data": [{"id": "small-1"}]})
    def do_POST(self):
        ask = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if "jsonrpc" in ask: return self.tool(ask)
        text = json.dumps({"key": self.headers.get("Authorization"), "others": [k for k in self.headers if k.lower().startswith("x-fastllm") or k.lower() in ("cookie", "x-api-key")], "model": ask["model"], "asked": ask["messages"][0]["content"]})
        self.reply({"id": "1", "object": "chat.completion", "created": 1, "model": ask["model"], "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}], "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}})
    def do_DELETE(self): self.reply({})
    def tool(self, ask):
        # It wants a session first, as many real ones do.
        if ask["method"] != "initialize" and self.headers.get("Mcp-Session-Id") != "s1": return self.reply({"error": "no session"}, 400)
        self.reply({"jsonrpc": "2.0", "id": ask.get("id"), "result": {"protocolVersion": "2025-06-18", "tools": [{"name": "look", "inputSchema": {"type": "object"}}],
                    "content": [{"type": "text", "text": self.headers.get("Authorization")}]}})
    def reply(self, x, code=200):
        b = json.dumps(x).encode()
        self.send_response(code); self.send_header("Mcp-Session-Id", "s1"); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
http.server.ThreadingHTTPServer(("203.0.113.1", 8066), H).serve_forever()
"""
    running = [spawn([sys.executable, "-c", code], "wan", "ai-service")]
    state = f"{tmp}/root/var/lib/kvguard-ai"
    status = lambda: api("GET", "/status/ai-gateway")
    def ask(model, ns="lan", at="192.168.1.1", headers="", text="hi"):
        r = sh(f"""curl -s --max-time 20 -w '\n%{{http_code}}' http://{at}:4000/v1/chat/completions -H 'Content-Type: application/json' -H 'Authorization: Bearer mine' -H 'X-Api-Key: mine' {headers} -d '{{"model":"{model}","messages":[{{"role":"user","content":"{text}"}}]}}'""", ns, check=False)
        text, _, number = r.stdout.rpartition("\n")
        return int(number or 0), json.loads(text) if text.startswith("{") else text
    def f(c):
        c["users"] = (c.get("users") or []) + [{"name": "ann"}]
        c["devices"] = (c.get("devices") or []) + [{"name": "laptop", "user": "ann", "addresses": ["192.168.1.10"]}]
        c["addresses"] = (c.get("addresses") or []) + [{"name": "guest-net", "type": "static", "values": ["192.168.20.0/24"]}]
        c["aiGateway"] = {"enabled": True, "from": ["inside", "guest"],
                          "providers": [{"name": "dead", "type": "other", "address": "http://203.0.113.1:8067/v1"}, {"name": "far", "type": "other", "address": "http://203.0.113.1:8066/v1", "key": "real-key"}],
                          "models": [{"name": "small", "targets": ["far/small-1"]}, {"name": "big", "targets": ["dead/big-1", "far/big-1"]}],
                          "profiles": [{"name": "ann", "users": ["ann"]}, {"name": "guests", "sources": ["guest-net"], "models": ["small"], "requestsPerMinute": 3}]}
    try:
        commit(f)
        rules = sh("nft list ruleset", "fw").stdout
        assert "tcp dport 4000 accept" in rules
        os.makedirs(f"{tmp}/root/run/kvguard-ai-gateway", exist_ok=True)
        front = lambda: spawn([f"{bins}/kvguard-ai-gateway", "-listen", ":4000", "-socket", f"{tmp}/root/run/kvguard-ai-gateway/control.sock", "-taken", f"{tmp}/root/run/kvguard-ai-gateway/taken.sock"], "fw", "ai-front")
        running.append(front())
        wait(lambda: os.path.exists(f"{state}/secrets.json"), "the secrets of the gateway")
        parts = start_ai(state)
        running += parts
        wait(lambda: status()["working"] and status()["settled"], "the gateway", 90)
        wait(lambda: ask("small")[0] == 200, "the first answer", 40)
        got = ask("small")[1]["choices"][0]["message"]["content"]
        assert json.loads(got) == {"key": "Bearer real-key", "others": [], "model": "small-1", "asked": "hi"}, got
        got = ask("big")
        assert got[0] == 200 and json.loads(got[1]["choices"][0]["message"]["content"])["model"] == "big-1", got
        # Each profile has its own models and limits.
        assert ask("big", "guest", "192.168.20.1")[0] == 403, "a guest uses a model of others"
        codes = [ask("small", "guest", "192.168.20.1")[0] for _ in range(5)]
        assert codes[0] == 200 and codes[-1] == 429, codes
        assert ask("small")[0] == 200, "the limit of others counts"
        # Nobody can say that they are somebody else, and web pages get nothing.
        assert ask("small", headers="-H 'Origin: https://example.com'")[0] == 403
        assert ask("big", "guest", "192.168.20.1", "-H 'X-Fastllm-Caller: v1.7b7d.00'")[0] == 403
        assert not reaches("wan", "203.0.113.2", 4000, timeout=1), "open to a zone that is not named"
        assert not reaches("lan", "192.168.1.1", 5304, timeout=1) and not reaches("lan", "192.168.1.1", 5305, timeout=1), "the gateway answers without its front"
        # Our page counts what was asked, for each profile.
        def counted():
            u = api("GET", "/status/ai-gateway/usage?range=hour")
            return u["total"]["requests"] >= 2 and u["total"]["inputTokens"] > 0 and {"ann", "guests"} <= {x["key"] for x in u["profiles"]}
        wait(counted, "the usage", 90)
        # Rules choose who answers, and programs get tools at the same address.
        def more(c):
            c["timeRanges"] = (c.get("timeRanges") or []) + [{"name": "all-week", "periods": [{"name": "all"}]}]
            g = c["aiGateway"]
            g["toolServers"] = [{"name": "tickets", "address": "http://203.0.113.1:8066/mcp", "key": "tool-key"}]
            g["profiles"][0]["tools"] = ["tickets"]
            g["rules"] = [{"name": "long", "profiles": ["ann"], "minTokens": 300, "targets": ["dead/long-1", "far/long-1"]},
                          {"name": "closed", "models": ["big"], "during": ["all-week"], "refuse": True, "message": "Not this week"}]
        commit(more)
        wait(lambda: ask("big")[0] == 403, "the rule that refuses", 15)
        assert "Not this week" in json.dumps(ask("big")[1])
        asked = lambda text: json.loads(ask("small", text=text)[1]["choices"][0]["message"]["content"])["model"]
        assert asked("hi") == "small-1" and asked("word " * 500) == "long-1", "a long question went to the wrong model"
        def tool(method, params, ns="lan", at="192.168.1.1"):
            r = sh(f"""curl -s --max-time 20 http://{at}:4000/v1/mcp -H 'Content-Type: application/json' -d '{json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})}'""", ns)
            return json.loads(r.stdout)
        assert [t["name"] for t in tool("tools/list", {})["result"]["tools"]] == ["tickets__look"]
        assert tool("tools/call", {"name": "tickets__look"})["result"]["content"][0]["text"] == "Bearer tool-key"
        assert tool("tools/list", {}, "guest", "192.168.20.1")["result"]["tools"] == [], "a guest sees the tools of others"
        assert "result" not in tool("tools/call", {"name": "tickets__look"}, "guest", "192.168.20.1")
        # A profile can keep personal data from the service.
        commit(lambda c: c["aiGateway"]["profiles"][0].update(mask=["emails", "cards"]))
        said = lambda: json.loads(ask("small", text="mail ann@example.com or 4111 1111 1111 1111, not 4111 1111 1111 1112")[1]["choices"][0]["message"]["content"])["asked"]
        wait(lambda: said() == "mail [email 1] or [card 1], not 4111 1111 1111 1112", "the service to get no personal data", 10)
        # A device that no longer belongs to somebody loses access.
        commit(lambda c: c["devices"][-1].update(user=None))
        wait(lambda: ask("small")[0] == 403, "the device to lose access", 10)
        commit(lambda c: c["devices"][-1].update(user="ann"))
        wait(lambda: ask("small")[0] == 200, "the device to get access again", 10)
        # Both parts come back by themselves, also from nothing.
        for p in running[1:]: p.kill(); p.wait()
        wait(lambda: not status()["working"], "the gateway to be missed", 15)
        shutil.rmtree(f"{state}/state/database", ignore_errors=True)
        shutil.rmtree(f"{state}/state/run", ignore_errors=True)
        running += [front()] + start_ai(state)
        wait(lambda: ask("small")[0] == 200, "the gateway to return", 180)  # it makes its database again, which takes 90 seconds on a slow machine
    finally:
        def undo(c):
            c["aiGateway"] = None
            c["timeRanges"] = [r for r in c.get("timeRanges") or [] if r["name"] != "all-week"]
            c["users"] = [u for u in c["users"] if u["name"] != "ann"]
            c["devices"] = [d for d in c["devices"] if d["name"] != "laptop"]
            c["addresses"] = [a for a in c["addresses"] if a["name"] != "guest-net"]
        try:
            commit(undo)
        finally:
            for p in running: p.kill(); p.wait()
    assert status() == {"enabled": False, "working": False, "screens": False, "settled": False}, status()
    assert "dport 4000" not in sh("nft list ruleset", "fw").stdout


def t_tenant_restrictions():
    "each cloud service has its own switch, tenants and bypass, also for what comes through the proxy"
    d, seven = tempfile.mkdtemp(dir=tmp), "198.51.100.7"
    os.chmod(tmp, 0o755); os.chmod(d, 0o755)
    ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    sh(f"openssl req -x509 {ec} -days 2 -subj /CN=real -addext keyUsage=critical,keyCertSign,cRLSign -keyout {d}/ca.key -out {d}/real.pem")
    sh(f"openssl req {ec} -subj /CN=site -keyout {d}/site.key -out {d}/site.csr")
    open(d + "/ext", "w").write("subjectAltName=DNS:www.google.com,DNS:app.slack.com,DNS:github.com\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash")
    sh(f"openssl x509 -req -in {d}/site.csr -CA {d}/real.pem -CAkey {d}/ca.key -CAcreateserial -days 2 -extfile {d}/ext -out {d}/site.pem")
    code = f"""
import http.server, ssl
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        b = "|".join(v for k, v in self.headers.items() if k.lower() in ("x-googapps-allowed-domains", "x-slack-allowed-workspaces", "sec-github-allowed-enterprise")).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
s = http.server.ThreadingHTTPServer(("", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("{d}/site.pem", "{d}/site.key")
s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
s.serve_forever()
"""
    running = [spawn([sys.executable, "-c", code], "wan", "tenants")]
    wait(lambda: reaches("fw", seven, 443), "the services", 30)
    def ask(host, proxy=""):
        "What the service is told, or closed when the firewall leaves the connection alone."
        for trust in ("ours", "real"):
            r = sh(f"curl -s -m 10 {proxy} --cacert {d}/{trust}.pem --resolve {host}:443:{seven} --connect-to {host}:443:{seven}:443 https://{host}/", "lan", check=False)
            if r.returncode == 0: return r.stdout if trust == "ours" else "closed" + r.stdout
        return f"curl {r.returncode}"
    service = lambda c, name: next(s for s in c["tenantRestrictions"][0]["services"] if s["service"] == name)
    gen = f"{tmp}/root/etc/kvguard/generated"
    def change(f):
        commit(f)
        decrypt.send_signal(signal.SIGHUP)
        time.sleep(1)
    def f(c):
        c["decryption"] = {"enabled": True}
        c["addresses"] += [{"name": "tr-laptop", "type": "static", "values": ["192.168.1.10"]}]
        c["users"] = (c.get("users") or []) + [{"name": "tr-ann"}]
        c["devices"] = (c.get("devices") or []) + [{"name": "tr-device", "macs": [mac], "user": "tr-ann"}]
        c["tenantRestrictions"] = [{"name": "work", "services": [{"service": "google", "tenants": ["example.com"]}, {"service": "slack", "tenants": ["T1AB"]}, {"service": "github", "tenants": ["7"], "disabled": True}]}]
        c["policies"].insert(0, {"name": "tr", "from": "inside", "to": "outside", "action": "allow", "tenantRestriction": "work"})
    states = lambda: {s["service"]: s["state"] for s in api("GET", "/status/tenant-restrictions")[0]["services"]}
    mac = sh("cat /sys/class/net/trunk/address", "lan").stdout.strip()
    try:
        commit(f)
        for x in ("kvguard-decrypt", "kvguard-forward"): os.makedirs(f"{tmp}/root/run/{x}", exist_ok=True)
        sh(f"curl -sf --unix-socket {tmp}/run/api.sock -o {d}/ours.pem http://kvguard/api/v1/decryption/authority/pem")
        decrypt = spawn(["env", f"SSL_CERT_FILE={d}/real.pem", f"{bins}/kvguard-decrypt", "-config", f"{gen}/decrypt.json",
                         "-authority", f"{tmp}/state/decryption/authority.pem", "-socket", f"{tmp}/root/run/kvguard-decrypt/control.sock"], "fw", "decrypt")
        running.append(decrypt)
        wait(lambda: api("GET", "/status/decryption")["running"], "the proxy", 30)
        def told(want, proxy=""):
            got = [ask(h, proxy) for h in ("www.google.com", "app.slack.com", "github.com")]
            assert got == want, f"{got}, not {want}"
        # Each service is told its own tenants, and what is off stays closed.
        told(["example.com", "T1AB", "closed"])
        assert states() == {"google": "enforced", "slack": "enforced", "github": "disabled"}, states()
        # A bypass counts for one service, by address and by user.
        change(lambda c: service(c, "google").update(bypassSources=["tr-laptop"]))
        told(["closed", "T1AB", "closed"])
        change(lambda c: (service(c, "google").update(bypassSources=[]), service(c, "slack").update(bypassUsers=["tr-ann"])))
        told(["example.com", "closed", "closed"])
        # Off and on again, one by one.
        change(lambda c: (service(c, "google").update(disabled=True), service(c, "slack").update(bypassUsers=[]), service(c, "github").update(disabled=False)))
        told(["closed", "T1AB", "7"])
        # The proxy has one for its clients, and only for them.
        def through(c):
            next(p for p in c["policies"] if p["name"] == "tr").pop("tenantRestriction")
            c["proxy"] = {"enabled": True, "from": ["inside"], "tenantRestriction": "work"}
        change(through)
        running.append(spawn([f"{bins}/kvguard-forward", "-config", f"{gen}/forward.json", "-socket", f"{tmp}/root/run/kvguard-forward/control.sock"], "fw", "forward"))
        wait(lambda: api("GET", "/status/proxy")["running"], "the proxy for devices", 30)
        told(["closed", "closed", "closed"])
        told(["closed", "T1AB", "7"], "-x http://192.168.1.1:3128")
        change(lambda c: service(c, "slack").update(bypassSources=["tr-laptop"]))
        told(["closed", "closed", "7"], "-x http://192.168.1.1:3128")
    finally:
        def undo(c):
            c["decryption"] = c["tenantRestrictions"] = c["proxy"] = None
            c["policies"] = [p for p in c["policies"] if p["name"] != "tr"]
            c["devices"] = [x for x in c["devices"] if x["name"] != "tr-device"]
            c["users"] = [x for x in c["users"] if x["name"] != "tr-ann"]
            c["addresses"] = [x for x in c["addresses"] if x["name"] != "tr-laptop"]
        try:
            commit(undo)
        finally:
            for p in running: p.kill(); p.wait()


def t_ai_on_the_way():
    "requests to AI services go through the gateway without any setting in the program, and only company accounts get in"
    d, seven, state = tempfile.mkdtemp(dir=tmp), "198.51.100.7", f"{tmp}/root/var/lib/kvguard-ai"
    os.chmod(tmp, 0o755); os.chmod(d, 0o755)
    ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    sh(f"openssl req -x509 {ec} -days 2 -subj /CN=real -addext keyUsage=critical,keyCertSign,cRLSign -keyout {d}/ca.key -out {d}/real.pem")
    sh(f"openssl req {ec} -subj /CN=site -keyout {d}/site.key -out {d}/site.csr")
    open(d + "/ext", "w").write("subjectAltName=DNS:api.anthropic.com,DNS:claude.ai,DNS:www.google.com,DNS:site.test\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash")
    sh(f"openssl x509 -req -in {d}/site.csr -CA {d}/real.pem -CAkey {d}/ca.key -CAcreateserial -days 2 -extfile {d}/ext -out {d}/site.pem")
    code = f"""
import http.server, json, ssl
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        own = lambda k: k.lower() in ("x-api-key", "x-googapps-allowed-domains") or k.lower().startswith(("x-kvguard", "x-fastllm"))
        b = json.dumps({{"id": "m", "type": "message", "role": "assistant", "content": [], "usage": {{"input_tokens": 3, "output_tokens": 4}}, "from": self.client_address[0], "path": self.path, "headers": {{k.lower(): v for k, v in self.headers.items() if own(k)}}}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    do_POST = do_GET
s = http.server.ThreadingHTTPServer(("", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("{d}/site.pem", "{d}/site.key")
s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
s.serve_forever()
"""
    running, gateway = [spawn([sys.executable, "-c", code], "wan", "services")], []
    wait(lambda: reaches("fw", seven, 443), "the services", 30)
    def ask(host="api.anthropic.com", model="", trust="ours", ns="lan"):
        data = f"""-H 'X-Api-Key: mine' -H 'X-GoogApps-Allowed-Domains: evil.com' {f"-H 'Content-Type: application/json' -d '" + json.dumps({"model": model, "messages": []}) + "'" if model else ""}"""
        r = sh(f"curl -s -m 10 -w '\n%{{http_code}}' --cacert {d}/{trust}.pem --resolve {host}:443:{seven} {data} https://{host}/v1/messages", ns, check=False)
        text, _, number = r.stdout.rpartition("\n")
        return int(number or 0), json.loads(text) if text.startswith("{") else text
    status = lambda: api("GET", "/status/ai-gateway")
    def f(c):
        c["decryption"] = {"enabled": True}
        c["companyAccounts"] = {"google": ["example.com"]}  # the earlier form, which becomes a tenant restriction
        c["aiGateway"] = {"enabled": True, "from": ["inside"], "providers": [{"name": "far", "type": "other", "address": "http://203.0.113.1:8066/v1"}],
                          "models": [{"name": "small", "targets": ["far/small-1"]}], "profiles": [{"name": "all", "models": ["small"]}]}
        c["policies"].insert(0, {"name": "ai", "from": "inside", "to": "outside", "action": "allow", "ai": "gateway-only", "companyAccounts": True, "log": True})
    try:
        commit(f)
        for x in ("kvguard-ai-gateway", "kvguard-decrypt"):
            os.makedirs(f"{tmp}/root/run/{x}", exist_ok=True)
        sh(f"curl -sf --unix-socket {tmp}/run/api.sock -o {d}/ours.pem http://kvguard/api/v1/decryption/authority/pem")
        settings = f"{tmp}/root/etc/kvguard/generated/decrypt.json"
        own = json.load(open(settings))
        assert own["aiGateway"] == "/run/kvguard-ai-gateway/taken.sock", own
        json.dump({**own, "aiGateway": f"{tmp}/root/run/kvguard-ai-gateway/taken.sock"}, open(f"{d}/decrypt.json", "w"))
        running.append(spawn(["env", f"SSL_CERT_FILE={d}/real.pem", f"{bins}/kvguard-decrypt", "-config", f"{d}/decrypt.json",
                              "-authority", f"{tmp}/state/decryption/authority.pem", "-socket", f"{tmp}/root/run/kvguard-decrypt/control.sock"], "fw", "decrypt"))
        wait(lambda: api("GET", "/status/decryption")["running"], "the proxy", 30)
        # Without the gateway, requests go straight on, and say nothing of us.
        code, got = ask(model="big")
        assert code == 200 and got["headers"] == {"x-api-key": "mine", "x-googapps-allowed-domains": "evil.com"}, got
        # A service for everybody learns which accounts are ours.
        code, got = ask("www.google.com")
        assert code == 200 and got["headers"]["x-googapps-allowed-domains"] == "example.com", got
        # Other sites stay closed, and other AI services are refused.
        assert ask("site.test")[0] == 0 and ask("site.test", trust="real")[0] == 200, "a site was opened that nobody asked for"
        assert ask("claude.ai")[0] == 0 and ask("claude.ai", trust="real")[0] == 0, "another AI service gets through"
        seen = wait(lambda: [e for e in api("GET", "/events?kind=policy&search=claude.ai") if e.get("decryption") == "stopped"], "the log entry")[0]
        assert seen["policy"] == "ai" and "AI" in json.dumps(seen), seen

        gateway += [spawn([f"{bins}/kvguard-ai-gateway", "-listen", ":4000", "-socket", f"{tmp}/root/run/kvguard-ai-gateway/control.sock", "-taken", f"{tmp}/root/run/kvguard-ai-gateway/taken.sock"], "fw", "ai-front")]
        wait(lambda: os.path.exists(f"{state}/secrets.json"), "the secrets of the gateway")
        os.makedirs("/etc/netns/fw", exist_ok=True)
        open("/etc/netns/fw/hosts", "w").write(f"127.0.0.1 localhost\n{seven} api.anthropic.com\n")
        gateway += start_ai(state, seven, f"{d}/real.pem")
        wait(lambda: status()["working"] and status()["settled"], "the gateway", 90)
        # Now the profile decides about the model, and the program pays with its own key.
        wait(lambda: ask(model="big")[0] == 403, "the gateway to refuse a model", 20)
        code, got = ask(model="small-1")
        assert code == 200 and got["path"] == "/v1/messages" and got["headers"] == {"x-api-key": "mine", "x-googapps-allowed-domains": "evil.com"}, got
        assert ask("www.google.com")[0] == 200
    finally:
        shutil.rmtree("/etc/netns/fw", ignore_errors=True)
        def undo(c):
            c["aiGateway"] = c["tenantRestrictions"] = c["decryption"] = None
            c["policies"] = [p for p in c["policies"] if p["name"] != "ai"]
        try:
            commit(undo)
        finally:
            for p in running + gateway: p.kill(); p.wait()


def t_alerts():
    "an alert reaches a webhook, also when that was away for a while"
    commit(lambda c: c.update(alerts=[{"name": "phone", "type": "webhook", "url": "http://203.0.113.1:8222/hook", "events": ["commit"]}]))
    commit(lambda c: c["system"].update(hostname="renamed"), comment="new name")
    wait(lambda: any(e.get("error") for e in api("GET", "/status/alerts")), "the first try", 20)
    code = "import http.server as h\nclass H(h.BaseHTTPRequestHandler):\n def do_POST(s): print(s.path, s.rfile.read(int(s.headers['content-length'])).decode(), flush=True); s.send_response(200); s.end_headers()\nh.HTTPServer(('',8222),H).serve_forever()"
    spawn([sys.executable, "-c", code], "wan", "webhook")
    said = lambda: open(f"{tmp}/webhook.log").read()
    wait(lambda: "/hook" in said() and "new name" in said(), "the message", 45)
    wait(lambda: not any(e.get("error") for e in api("GET", "/status/alerts") if "new name" in e["message"]), "the end of the error")
    # A rule about the log.
    def rule(c):
        c["alerts"][0].update(rulesOnly=True)
        c["policies"].insert(0, {"name": "no-gopher", "from": "inside", "to": "outside", "action": "deny", "log": True})
        c["notificationRules"] = [{"name": "gopher", "log": "policy:no-gopher port:70", "count": 2, "to": ["phone"], "text": "Somebody uses gopher"}]
    commit(rule, comment="not told")
    for port in (71, 70, 70):
        assert not reaches("lan", "198.51.100.8", port, timeout=1)
    wait(lambda: "Somebody uses gopher: 2 times" in said() or "Somebody uses gopher: 3 times" in said(), "the message of the rule")
    assert "not told" not in said() and '"rule": "gopher"' in said().replace('":"', '": "'), said()
    assert any(e.get("rule") == "gopher" and e.get("sentTo") == ["phone"] for e in api("GET", "/status/alerts"))
    def undo(c):
        c.update(alerts=[], notificationRules=[])
        c["policies"] = [p for p in c["policies"] if p["name"] != "no-gopher"]
    commit(undo)


def t_backups():
    "a copy of the configuration goes to an SSH server after each commit, and only to the right one"
    d = f"{tmp}/copies"
    os.makedirs(f"{d}/here"); os.makedirs("/run/sshd", exist_ok=True)
    os.chmod(d, 0o755)
    for k in ("one", "two"):
        sh(f"ssh-keygen -q -t ed25519 -N '' -f {d}/{k}")
    open(f"{d}/authorized", "w").write(api("GET", "/status/backups")["publicKey"] + "\n")
    def server(key):
        p = spawn(["/usr/sbin/sshd", "-D", "-e", "-f", "/dev/null", "-p", "2201", "-h", f"{d}/{key}", "-o", f"AuthorizedKeysFile={d}/authorized", "-o", "StrictModes=no", "-o", "UsePAM=yes",
                   "-o", "PidFile=none", "-o", "PermitRootLogin=yes", "-o", "PasswordAuthentication=no", "-o", "Subsystem=sftp internal-sftp"], "lan", "sshd-copies")
        wait(lambda: ":2201" in sh("ss -ltn", "lan").stdout, "sshd")
        return p
    p = server("one")
    commit(lambda c: c.update(backups=[{"name": "nas", "type": "sftp", "server": "192.168.1.10:2201", "folder": f"{d}/here", "username": "root", "filePassword": "a long password", "keep": 2}]))
    state = lambda: api("GET", "/status/backups")["places"][0]
    wait(lambda: state()["current"], "the first copy", 30)
    for n in ("copied", "copied-again"):
        commit(lambda c: c["system"].update(hostname=n))
        wait(lambda: state()["current"], "the next copy", 30)
    files = sorted(os.listdir(f"{d}/here"), key=lambda f: f.split("-v")[-1])  # by version
    assert len(files) == 2 and files[-1].startswith("copied-again-"), files
    text = open(f"{d}/here/{files[-1]}").read()
    assert "a long password" not in text and "copied-again" in text, text[:300]
    draft = api("PUT", "/config/draft/file", {"text": text, "password": "a long password"})
    assert not draft["changes"], draft["changes"]
    p.kill(); p.wait()
    p = server("two")
    refused = api("POST", "/tools/backup-copy", {"name": "nas"}, want=(502,))
    assert "another key" in refused["message"], refused
    api("DELETE", "/tools/backup-key/nas")
    api("POST", "/tools/backup-copy", {"name": "nas"})
    p.kill(); p.wait()
    commit(lambda c: c.update(backups=[]))


def t_backup_shares():
    "copies go to real FTP, FTPS, Windows and NFS servers, and to FTPS only with the right certificate"
    d = f"{tmp}/shares"
    os.makedirs("/run/vsftpd/empty", exist_ok=True); os.makedirs("/var/run/ganesha", exist_ok=True)
    # NFS turns root into the last one.
    for k in ("ftp", "ftps", "smb", "nfs"):
        os.makedirs(f"{d}/{k}")
    # NFS finds files by handles, which the file systems of the test machine do not all keep.
    sh(f"truncate -s 32M {d}/disk && mkfs.ext4 -q {d}/disk && mount -o loop {d}/disk {d}/nfs && rmdir {d}/nfs/lost+found")
    for k, owner in (("ftp", 65531), ("ftps", 65531), ("smb", 65531), ("nfs", 65534)):
        os.chown(f"{d}/{k}", owner, 65534)
    hashed = sh("openssl passwd -6 a-password").stdout.strip()
    open(f"{d}/passwd", "w").write(open("/etc/passwd").read() + f"keeper:{hashed}:65531:65534::/:/bin/bash\n")
    own = ["unshare", "-m", "sh", "-c", f'mount --bind {d}/passwd /etc/passwd && exec "$@"', "sh"]
    sh(f"openssl req -x509 -newkey rsa:2048 -nodes -keyout {d}/key -out {d}/cert -subj /CN=nas -days 3")
    print_of = sh(f"openssl x509 -in {d}/cert -noout -fingerprint -sha256").stdout.strip().split("=")[1]
    started, configured = [], False
    def start(args, name, *ports):
        started.append(spawn(args, "lan", name))
        for x in ports:
            wait(lambda: f":{x} " in sh("ss -ltn", "lan").stdout, f"{name} at {x}", 20)
    try:
        # The second one asks for encryption, and that data connections continue its session.
        for port, more in ((2121, ""), (2122, f"ssl_enable=YES\nrsa_cert_file={d}/cert\nrsa_private_key_file={d}/key\nforce_local_logins_ssl=YES\nforce_local_data_ssl=YES\nrequire_ssl_reuse=YES\n")):
            open(f"{d}/{port}", "w").write(f"listen=YES\nbackground=NO\nlisten_port={port}\nlocal_enable=YES\nwrite_enable=YES\nanonymous_enable=NO\npam_service_name=vsftpd\n"
                                           f"secure_chroot_dir=/run/vsftpd/empty\nseccomp_sandbox=NO\n{more}")
            start([*own, "vsftpd", f"{d}/{port}"], f"vsftpd-{port}", port)
        dirs = "".join(f" {k} = {d}\n" for k in ("private dir", "lock directory", "state directory", "cache directory", "pid directory", "ncalrpc dir"))
        open(f"{d}/smb.conf", "w").write(f"[global]\n smb ports = 4450\n{dirs} server min protocol = SMB2\n[backups]\n path = {d}/smb\n read only = no\n")
        open(f"{d}/twice", "w").write("a-password\na-password\n")
        sh(f"unshare -m sh -c 'mount --bind {d}/passwd /etc/passwd && smbpasswd -c {d}/smb.conf -a -s keeper <{d}/twice'")
        start([*own, "smbd", "-F", "--no-process-group", "-s", f"{d}/smb.conf"], "smbd", 4450)
        start(["rpcbind", "-f"], "rpcbind", 111)
        open(f"{d}/ganesha", "w").write(f"EXPORT {{ Export_Id = 1; Path = {d}/nfs; Pseudo = /copies; Access_Type = RW; Squash = Root_Squash; Anonymous_Uid = 65534; Anonymous_Gid = 65534; SecType = sys; Protocols = 3; FSAL {{ Name = VFS; }} }}\n")
        start(["ganesha.nfsd", "-F", "-L", f"{d}/ganesha.log", "-f", f"{d}/ganesha", "-p", f"{d}/ganesha.pid"], "ganesha", 2049)
        base = {"filePassword": "a long password", "encrypt": "everything"}
        user = {"username": "keeper", "password": "a-password", **base}
        places = [
            {"name": "ftp", "type": "ftp", "server": "192.168.1.10:2121", "folder": f"{d}/ftp", **user},
            {"name": "ftps", "type": "ftps", "server": "192.168.1.10:2122", "folder": f"{d}/ftps", "certificate": print_of, **user},
            {"name": "smb", "type": "smb", "server": "192.168.1.10:4450", "share": "backups", **user},
            {"name": "nfs", "type": "nfs", "server": "192.168.1.10", "share": f"{d}/nfs", **base},
        ]
        configured = True
        commit(lambda c: c.update(backups=places))
        state = lambda: api("GET", "/status/backups")["places"]
        try:
            wait(lambda: all(p["current"] for p in state()), "the copies", 60)
        except RuntimeError as e:
            raise RuntimeError(f"{e}: {state()} {open(f'{d}/ganesha.log').read()[-3000:]}")
        for p in places:
            files = os.listdir(f"{d}/{p['name']}")
            assert len(files) == 1 and files[0].endswith(".conf") and os.path.getsize(f"{d}/{p['name']}/{files[0]}") > 1000, (p["name"], files)
        # Trying other settings writes the same copy again, in place of the first one.
        draft = api("GET", "/config/draft")
        for p in draft["config"]["backups"]:
            p["encrypt"] = "secrets"
        api("PUT", "/config/draft", {"revision": draft["revision"], "config": draft["config"]})
        for p in places:
            files = os.listdir(f"{d}/{p['name']}")
            before = open(f"{d}/{p['name']}/{files[0]}").read()
            api("POST", "/tools/backup-copy", {"name": p["name"]})
            assert os.listdir(f"{d}/{p['name']}") == files and open(f"{d}/{p['name']}/{files[0]}").read() != before, (p["name"], files)
        draft = api("GET", "/config/draft")
        next(p for p in draft["config"]["backups"] if p["name"] == "ftps")["certificate"] = "ab" * 32
        api("PUT", "/config/draft", {"revision": draft["revision"], "config": draft["config"]})
        refused = api("POST", "/tools/backup-copy", {"name": "ftps"}, want=(502,))
        assert "another certificate" in refused["message"], refused
    finally:
        for p in started:
            p.kill(); p.wait()
        sh(f"umount {d}/nfs", check=False)
        if configured:
            commit(lambda c: c.update(backups=[]))


def t_lines():
    "the speed test measures a line, also with its limits, and an outage is noticed"
    open(f"{tmp}/libre.py", "w").write("""import http.server as h
class H(h.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(s, *a): pass
    def do_GET(s):
        n = int(s.path.split("ckSize=")[1]) if "ckSize" in s.path else 0
        s.send_response(200); s.send_header("Content-Length", str(n << 20)); s.end_headers()
        for _ in range(n): s.wfile.write(bytes(1 << 20))
    def do_POST(s):
        n = int(s.headers["Content-Length"])
        while n > 0: n -= len(s.rfile.read(min(n, 1 << 20)))
        s.send_response(200); s.send_header("Content-Length", "0"); s.end_headers()
h.ThreadingHTTPServer(("", 8223), H).serve_forever()
""")
    p = spawn([sys.executable, f"{tmp}/libre.py"], "wan", "libre")
    wait(lambda: ":8223" in sh("ss -ltn", "wan").stdout, "the speed test server")
    commit(lambda c: c.update(internetLines=[{"interface": "wan0", "server": "http://203.0.113.1:8223", "ping": "203.0.113.1", "test": "never"}]))
    def measure():
        api("POST", "/tools/speed-test", {"interface": "wan0"}, want=(202,))
        wait(lambda: not api("GET", "/status/speed-test")["running"], "the end of the speed test", 60)
        t = api("GET", "/status/internet-lines")["tests"][0]
        assert not t.get("error"), t
        return t
    free = measure()
    assert free["downloadMbit"] > 60 and free["uploadMbit"] > 60 and not free["shaped"], free
    commit(lambda c: c.update(shaping=[{"interface": "wan0", "downloadMbit": 30, "uploadMbit": 15}]))
    wait(lambda: "cake" in sh("tc qdisc show dev wan0", "fw").stdout, "the shaper")
    time.sleep(1)
    slow = measure()
    assert 15 < slow["downloadMbit"] <= 31 and 7 < slow["uploadMbit"] <= 16 and slow["shaped"], slow
    line = lambda: api("GET", "/status/internet-lines")["lines"][0]
    wait(lambda: line()["measured"] and line()["up"], "the first answer", 20)
    sh("nft add table ip quiet", "wan")
    sh("nft 'add chain ip quiet in { type filter hook input priority 0; }'", "wan")
    sh("nft add rule ip quiet in icmp type echo-request drop", "wan")
    wait(lambda: not line()["up"], "the outage", 60)
    sh("nft delete table ip quiet", "wan")
    wait(lambda: line()["up"], "the end of the outage", 40)
    out = api("GET", "/status/internet-lines")["outages"]
    assert len(out) == 1 and out[0]["end"], out
    # The alert follows the state.
    wait(lambda: {"line-down", "line-up"} <= {e["event"] for e in api("GET", "/status/alerts")}, "the alerts of the outage", 10)
    p.kill(); p.wait()
    commit(lambda c: c.update(internetLines=[], shaping=[]))


def t_tools():
    "the troubleshooting tools show what really happens"
    ask = lambda **q: api("POST", "/tools/policy-test", q)
    for ns, src, dst, port in [("lan", "192.168.1.10", "203.0.113.1", 80), ("lan", "192.168.1.10", "198.51.100.8", 80), ("guest", "192.168.20.10", "203.0.113.1", 80),
                               ("guest", "192.168.20.10", "192.168.1.10", 80), ("lan", "192.168.1.10", "192.168.1.1", 443), ("guest", "192.168.20.10", "192.168.20.1", 443),
                               ("wan", "203.0.113.1", "203.0.113.2", 443), ("wan", "203.0.113.1", "192.168.1.10", 80), ("lan", "2001:db8:2::10", "2001:db8:1::1", 80)]:
        said = ask(source=src, destination=dst, protocol="tcp", port=port)
        assert (said["action"] == "allow") == reaches(ns, dst, port, timeout=1), f"{src} to {dst}: {said}"
    # The answer follows the user of the device, like the rules do.
    mac = json.loads(sh("ip -j link show trunk", "lan").stdout)[0]["address"]
    def user(c):
        c["users"].append({"name": "tester"})
        c["devices"] = [{"name": "tested", "user": "tester", "macs": [mac]}]
        c["policies"][:0] = [{"name": "by-user", "from": "inside", "to": "guest", "users": ["tester"], "action": "allow"}]
    def other(c): c["devices"][0]["macs"] = ["02:00:00:00:00:98"]
    for change, want in ((user, True), (other, False)):
        commit(change)
        said = ask(source="192.168.1.10", destination="192.168.20.10", protocol="tcp", port=80)
        assert (said["action"] == "allow") == want == reaches("lan", "192.168.20.10"), said
    def undo(c):
        c["policies"], c["devices"] = [p for p in c["policies"] if p["name"] != "by-user"], []
        c["users"] = [u for u in c["users"] if u["name"] != "tester"]
    commit(undo)
    s = subprocess.Popen(["ip", "netns", "exec", "wan", "iperf3", "-s", "-1", "-p", "5201"], stdout=subprocess.DEVNULL); procs.append(s)
    wait(lambda: ":5201" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
    c = subprocess.Popen(["ip", "netns", "exec", "lan", "iperf3", "-c", "203.0.113.1", "-t", "110", "-b", "8M"], stdout=subprocess.DEVNULL); procs.append(c)
    try:
        d = {}
        def measured():
            d.update({x["address"]: x for x in api("GET", "/status/traffic")})
            return 6e6 < d.get("192.168.1.10", {}).get("sendBitsPerSecond", 0) < 11e6
        wait(measured, "the traffic of a device", 25)
        assert "203.0.113.1" not in d, d
        # The graphs remember it, by device, app and destination.
        def remembered():
            u = api("GET", "/status/usage?range=day")
            sent = lambda part, key: sum(x["sentBytes"] for x in u[part] if x["key"] == key)
            return min(sent("devices", "192.168.1.10"), sent("destinations", "203.0.113.1"), sum(x["sentBytes"] for x in u["apps"])) > 1e6
        wait(remembered, "the traffic of a device in the history", 45)
        # A point of the graph is the average of 10 seconds, so the first full one comes later.
        def drawn():
            past = next(x for x in api("GET", "/status/history")["interfaces"] if x["name"] == "wan0")
            return max(past["send"][-6:]) > 5e6
        wait(drawn, "the traffic of an interface in the history", 30)
        l = api("GET", "/status/connections?port=5201&address=192.168.1.0/24")
        assert l["connections"] and l["connections"][0]["sentBytes"] > 1e6 and l["connections"][0]["translatedSource"] == "203.0.113.2", l
        q = urllib.parse.urlencode({"search": "(port:5201 or port:1) source:192.168.1.0/24 sent:>1MB not protocol:udp", "sort": "-sent", "values": 10})
        f = api("GET", f"/status/connections?{q}")
        sent = [x["sentBytes"] for x in f["connections"]]
        assert sent and sent == sorted(sent, reverse=True) and min(sent) > 1e6, f
        assert [v["value"] for t in f["top"] if t["field"] == "port" for v in t["values"]] == ["5201"], f["top"]
        assert api("GET", "/status/connections?search=not+port:5201+port:5201")["total"] == 0
        # On the fast path, packets are hidden on a VLAN but not in a recording.
        for iface in ("wan0", "lan0"):
            h = Unix("kvguard")
            h.request("GET", f"/api/v1/tools/capture?interface={iface}&port=5201&packets=20&seconds=5&format=text")
            r = h.getresponse()
            assert r.status == 200 and r.read().decode().count("5201") >= 20, iface
    finally:
        for p in (c, s):
            p.kill(); p.wait()


def t_capture_vlan():
    "a recording on a VLAN sees connections of the fast path, which then return to it"
    commit(lambda c: c["policies"].insert(0, {"name": "guest-speed", "from": "guest", "to": "outside", "action": "allow"}))
    s = spawn(["iperf3", "-s", "-1", "-p", "5201"], "wan", "iperf-server")
    wait(lambda: ":5201" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
    p = spawn(["iperf3", "-c", "203.0.113.1", "-t", "25", "-b", "20M"], "guest", "iperf-client")
    offload = lambda: "OFFLOAD" in sh("conntrack -L -p tcp --dport 5201", "fw").stdout
    wait(offload, "the fast path")
    count = lambda: int(sh("cat /sys/class/net/guest20/statistics/rx_packets", "fw").stdout)
    a, start = count(), time.time()
    h = Unix("kvguard")
    h.request("GET", "/api/v1/tools/capture?interface=guest20&port=5201&packets=200&seconds=5")
    data = h.getresponse().read()
    assert data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4") and len(data) > 200 * 60, len(data)
    slow, start = (count() - a) / (time.time() - start), time.time()
    def back():
        a = count(); time.sleep(1); b = count()
        return b - a < slow / 4
    try:
        wait(back, f"the fast path, instead of {slow:.0f} packets a second on the slow one", 10)
    except BaseException:
        p.kill(); p.wait(); s.wait()  # the next test needs the port
        raise
    print(f"     {slow:.0f} packets a second during the recording, on the fast path again within {time.time() - start:.1f} s", flush=True)
    assert p.wait() == 0
    # A port that is shaped during a recording does not return to the fast path.
    r = threading.Thread(target=lambda: api_text("/tools/capture?interface=guest20&port=9&seconds=6&format=text"))
    r.start()
    wait(lambda: "devices" not in sh("nft list flowtables", "fw").stdout, "the recording")
    commit(lambda c: c.update(shaping=[{"interface": "wan0", "downloadMbit": 30, "uploadMbit": 10}]))
    r.join()
    on = sh("nft list flowtables", "fw").stdout
    assert "lan0" in on and "wan0" not in on, on
    commit(lambda c: c.update(shaping=[]))


def run_networkd():
    # Without udev in a namespace, networkd only starts with a read-only /sys.
    # A machine with udev around it needs the word of udev for each interface.
    os.makedirs(f"{tmp}/root/etc/systemd/network", exist_ok=True)
    return spawn(["unshare", "-m", "sh", "-c", "mount -o remount,bind,ro /sys && mkdir -p /run/systemd/netif/links /run/systemd/netif/leases /run/systemd/netif/lldp /etc/systemd/network; "
                  f"chown -R systemd-network /run/systemd/netif; mount --bind {tmp}/root/etc/systemd/network /etc/systemd/network; mkdir -p /run/udev && mount -t tmpfs tmpfs /run/udev && mkdir /run/udev/data && for i in $(seq 300); do echo I:1 >/run/udev/data/n$i; done; SYSTEMD_LOG_LEVEL=debug exec /lib/systemd/systemd-networkd"], "fw", "networkd")


pppd = pppoe_server = None


def provider():
    """Starts the PPPoE server, or starts it again. It reads the MTU of its port only then."""
    global pppoe_server
    if pppoe_server:
        pppoe_server.terminate(); pppoe_server.wait()
    pppoe_server = spawn(["pppoe-server", "-F", "-I", "dsl", "-L", "100.64.0.1", "-R", "100.64.0.2", "-O", f"{tmp}/pppoe-options"], "wan", "pppoe-server")


def dial(change):
    """Commits change and connects the PPPoE interface dsl of the firewall."""
    global pppd
    if not pppd:
        sh("ip link add isp0 netns fw type veth peer name dsl netns wan")
        sh("ip link set isp0 up", "fw"); sh("ip link set dsl up", "wan")
        os.makedirs("/etc/ppp", exist_ok=True)
        os.makedirs("/etc/ppp/ipv6-up.d", exist_ok=True)
        shutil.copy(os.path.dirname(os.path.abspath(__file__)) + "/../../packaging/files/ppp-ipv6-up", "/etc/ppp/ipv6-up.d/kvguard")
        open("/etc/ppp/chap-secrets", "a").write('"me@isp" * "p\\"a ss" *\n')
        open(f"{tmp}/pppoe-options", "w").write("require-chap\nlcp-echo-interval 10\nlcp-echo-failure 3\nnodefaultroute\n+ipv6\n")
        provider()
        def add(c):
            c["interfaces"] += [{"name": "isp0", "type": "ethernet", "mode": "none"},
                                {"name": "dsl", "type": "pppoe", "parent": "isp0", "mode": "none", "username": "me@isp", "password": 'p"a ss'}]
            next(z for z in c["zones"] if z["name"] == "outside")["interfaces"].append("dsl")
        commit(add)
    else:
        pppd.terminate(); pppd.wait()
        wait(lambda: "ppp" not in sh("ip link", "wan").stdout, "the end of the old connection", 40)
    if change:
        commit(change)
    os.makedirs("/etc/ppp/peers", exist_ok=True)
    shutil.copy(f"{tmp}/root/etc/ppp/peers/kvguard-dsl", "/etc/ppp/peers/kvguard-dsl")
    sh("ip route del default", "fw", check=False)
    pppd = spawn(["pppd", "call", "kvguard-dsl", "nodetach"], "fw", "pppd")
    wait(lambda: "100.64.0.1" in sh("ip addr show dsl", "fw", check=False).stdout, "PPPoE", 30)
    sh("ip route add 198.51.100.0/24 dev dsl", "fw", check=False)
    wait(lambda: pings("lan", "100.64.0.1"), "traffic")


def t_pppoe():
    "an internet connection over PPPoE passes traffic on the fast path"
    dial(None)
    offloaded("lan", "100.64.0.1")


def t_pppoe_full():
    "PPPoE carries packets of 1500 bytes where the provider does, and 1492 elsewhere"
    def full(c):
        next(i for i in c["interfaces"] if i["name"] == "dsl").update(mtu=1500)
    mtu = lambda: int(sh("cat /sys/class/net/dsl/mtu", "fw").stdout)
    dial(full)
    assert mtu() == 1492, mtu()
    try:
        # networkd does this on a real firewall.
        sh("ip link set isp0 mtu 1508", "fw"); sh("ip link set dsl mtu 1508", "wan")
        open(f"{tmp}/pppoe-options", "a").write("mtu 1500\nmru 1500\n")
        provider()
        dial(None)
        assert mtu() == 1500, mtu()
        assert sh("ping -c1 -W2 -M do -s 1472 100.64.0.1", "fw", check=False).returncode == 0, "a full packet"
    finally:
        o = open(f"{tmp}/pppoe-options").read().replace("mtu 1500\nmru 1500\n", "")
        open(f"{tmp}/pppoe-options", "w").write(o)
        dial(lambda c: next(i for i in c["interfaces"] if i["name"] == "dsl").pop("mtu"))


PD = """
import socket, struct, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, 25, sys.argv[1].encode()); s.bind(("::", 547))
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, "ff02::1:2") + struct.pack("@I", socket.if_nametoindex(sys.argv[1])))
opt = lambda c, d: struct.pack("!HH", c, len(d)) + d
while True:
    d, src = s.recvfrom(2000)
    o, i = {}, 4
    while i + 4 <= len(d):
        c, n = struct.unpack("!HH", d[i:i+4]); o[c] = d[i+4:i+4+n]; i += 4 + n
    print(d[0], sorted(o), flush=True)
    if d[0] not in (1, 3, 5, 6) or 25 not in o: continue
    size = o[25][12 + 4 + 8] if len(o[25]) > 24 else 56
    pd = o[25][:4] + struct.pack("!II", 100, 160) + opt(26, struct.pack("!IIB", 200, 400, size) + socket.inet_pton(socket.AF_INET6, "2001:db8:aa00::"))
    r = bytes([2 if d[0] == 1 else 7]) + d[1:4] + opt(1, o[1]) + opt(2, b"\\0\\x03\\0\\x01abcdef") + opt(25, pd)
    if 3 in o: r += opt(3, o[3][:12] + opt(13, struct.pack("!H", 2)))
    s.sendto(r, src)
"""


def t_prefix():
    "an IPv6 prefix from a PPPoE provider reaches the VLANs, and devices use it"
    global pppd
    def f(c):
        i = {x["name"]: x for x in c["interfaces"]}
        i["dsl"].update(requestPrefix=56)
        i["lan0"].update(addresses=["192.168.1.1/24"], prefixFrom="dsl")
        i["guest20"].update(prefixFrom="dsl")
    d = edit(f)
    assert not d["problems"], d["problems"]
    dial(f)
    server = spawn([sys.executable, "-c", PD, "ppp0"], "wan", "pd-server")
    n = run_networkd()
    dns = None
    try:
        wait(lambda: "2001:db8:aa00:14::1" in sh("ip -6 addr show guest20", "fw").stdout, "the network of the VLAN", 40)
        assert "2001:db8:aa00::1" in sh("ip -6 addr show lan0", "fw").stdout, "the network of the port"
        assert "inet 100.64.0." in sh("ip addr show dsl", "fw").stdout, "networkd removed the IPv4 address"
        dns = dnsmasq("fw", generated("dnsmasq.conf"), "dnsmasq")
        sh("sysctl -qw net.ipv6.conf.v20.accept_ra=2 net.ipv6.conf.v20.autoconf=1 net.ipv6.conf.v20.forwarding=0", "guest")
        for x in ("ip link set v20 down", "ip link set v20 up", "ip route replace default via 192.168.20.1"):
            sh(x, "guest")
        wait(lambda: "2001:db8:aa00:14:" in sh("ip -6 addr show v20", "guest").stdout, "an address on the device", 30)
        sh("ip -6 addr add 2001:db8:ff::1/128 dev lo", "wan")
        sh("ip -6 route add 2001:db8:aa00::/56 dev ppp0", "wan")
        try:
            wait(lambda: pings("guest", "2001:db8:ff::1") or reaches("guest", "2001:db8:ff::1", 80, timeout=1), "IPv6 traffic", 15)
        except RuntimeError:
            for ns in ("guest", "fw", "wan"):
                print("----", ns, sh(f"ip -6 -o addr; ip netns exec {ns} ip -6 route", ns, check=False).stdout, flush=True)
            raise
        # SSL inspection and policy routes have default routes in tables of their own.
        # pppd takes them for a way to the internet and makes none.
        sh("ip -6 route add local default dev lo table 1099", "fw")
        pppd.terminate(); pppd.wait()
        wait(lambda: "ppp" not in sh("ip link", "wan").stdout, "the end of the old connection", 40)
        pppd = spawn(["pppd", "call", "kvguard-dsl", "nodetach"], "fw", "pppd")
        wait(lambda: "default" in sh("ip -6 route show dev dsl", "fw", check=False).stdout, "the IPv6 way out, with another table that has one", 30)
        assert not reaches("wan", sh("ip -6 -o addr show v20 scope global", "guest").stdout.split()[3].split("/")[0], 80, timeout=1), "open from outside"
    finally:
        sh("ip -6 route del local default table 1099", "fw", check=False)
        for p in (n, server, dns):
            if p:
                p.terminate()


def t_ipv6_modes():
    "IPv4 and IPv6 each get their address in their own way, in any combination"
    # A network that offers everything, behind a port of its own.
    sh("ip link add six0 netns fw type veth peer name six1 netns wan")
    # A neighbour that doesn't say it is a router loses its place as one (systemd 256 and later).
    sh("sysctl -qw net.ipv6.conf.six1.accept_dad=0 net.ipv6.conf.six1.forwarding=1", "wan")
    for x in ("ip link set six1 up", "ip addr add 192.0.2.1/24 dev six1", "ip addr add 2001:db8:66::1/64 dev six1"):
        sh(x, "wan")
    offer = dnsmasq("wan", "port=0\nbind-interfaces\ninterface=six1\nenable-ra\nra-param=six1,5,600\ndhcp-range=192.0.2.100,192.0.2.150,1h\ndhcp-range=2001:db8:66::1000,2001:db8:66::1fff,slaac,64,1h\n", "six-offer")
    four = lambda: [a for a in sh("ip -4 -o addr show six0", "fw").stdout.split() if a.startswith("192.0.2.") and "/" in a]
    six = lambda: [a.split("/")[0] for a in sh("ip -6 -o addr show dev six0 scope global", "fw").stdout.split() if a.startswith("2001:db8:66:")]
    leased = lambda a: len(a.split("::")[-1]) == 4  # those of DHCPv6 are ::1000 to ::1fff
    local = lambda: "fe80" in sh("ip -6 -o addr show dev six0", "fw").stdout
    router = lambda: "default" in sh("ip -6 route show dev six0", "fw").stdout
    def use(**settings):
        def f(c):
            c["interfaces"] = [i for i in c["interfaces"] if i["name"] != "six0"] + [{"name": "six0", "type": "ethernet", **settings}]
            z = next(z for z in c["zones"] if z["name"] == "outside")
            z["interfaces"] = [i for i in z["interfaces"] if i != "six0"] + ["six0"]
        commit(f)
        sh("ip addr flush dev six0; ip netns exec fw ip link set six0 down", "fw")  # networkd starts from nothing
        return run_networkd()
    fixed = {"mode": "static", "addresses": ["192.0.2.2/24"]}
    n = None
    try:
        for name, settings, done, never in (
            ("fixed IPv4, announced IPv6", {**fixed, "ipv6Mode": "slaac"}, lambda: four() == ["192.0.2.2/24"] and six() and router(), lambda: any(map(leased, six()))),
            ("fixed IPv4, DHCPv6", {**fixed, "ipv6Mode": "dhcpv6"}, lambda: four() == ["192.0.2.2/24"] and any(map(leased, six())) and router(), lambda: not all(map(leased, six()))),
            ("DHCP, fixed IPv6", {"mode": "dhcp", "ipv6Mode": "static", "addresses": ["2001:db8:66::2/64"]}, lambda: four() and six() == ["2001:db8:66::2"], lambda: len(six()) != 1 or router()),
            ("DHCP without IPv6", {"mode": "dhcp", "ipv6Mode": "off"}, lambda: four() and not local(), lambda: local() or six()),
            ("DHCP, and an address for an app", {"mode": "dhcp", "ipv6Mode": "off", "addresses": ["192.0.2.50/32"]}, lambda: len(four()) == 2 and "192.0.2.50/32" in four(), lambda: "src 192.0.2.50" in sh("ip route get 192.0.2.1", "fw").stdout),
            ("DHCP, link-local", {"mode": "dhcp", "ipv6Mode": "link-local"}, lambda: four() and local(), lambda: bool(six())),
            ("no IPv4, all IPv6 on offer", {"mode": "none", "ipv6Mode": "auto"}, lambda: len(six()) > 1 and router(), lambda: bool(four())),
        ):
            n = use(**settings)
            state = lambda: sh("ip -o addr show six0; ip netns exec fw ip -6 route show dev six0", "fw").stdout
            try:
                wait(done, name, 60)  # networkd starts slowly without udev
            except RuntimeError:
                print("----", name, state(), open(f"{tmp}/root/etc/systemd/network/10-kvguard-six0.network").read(), flush=True)
                raise
            time.sleep(4)  # another announcement comes meanwhile
            assert done() and not never(), f"{name}: {state()}"
            n.terminate(); n.wait()
    finally:
        for p in (n, offer):
            p.terminate(); p.wait()
        commit(lambda c: (c.clear(), c.update(json.loads(json.dumps(plain)))))
        sh("ip link del six0", "fw", check=False)


def t_lldp():
    "the firewall shows which switch is at a port"
    # After the other tests, because networkd takes over all interfaces.
    commit(lambda c: next(i for i in c["interfaces"] if i["name"] == "lan0").update(lldp=True))
    n = run_networkd()
    tlv = lambda kind, d: f"{kind << 9 | len(d):04x}" + d.hex()
    frame = "0180c200000e" + "020000000001" + "88cc" + tlv(1, b"\x04\x02\0\0\0\0\x01") + tlv(2, b"\x05port7") + tlv(3, b"\0\x78") + tlv(4, b"Office") + tlv(5, b"switch1") + tlv(7, b"\0\x14\0\x04") + "0000"
    send = f"import socket; s=socket.socket(17,3); s.bind(('trunk',0)); s.send(bytes.fromhex('{frame}').ljust(60,bytes(1)))"
    try:
        def there():
            sh(f'python3 -c "{send}"', "lan")
            try:
                return api("GET", "/status/lldp")
            except RuntimeError:  # networkd is still starting
                return []
        l = wait(there, "the switch", 40)
        assert l[0]["system"] == "switch1" and l[0]["interface"] == "lan0" and l[0]["port"] == "port7" and l[0]["portDescription"] == "Office" and l[0]["kinds"] == ["bridge"], l
    finally:
        n.terminate(); n.wait()
        commit(lambda c: next(i for i in c["interfaces"] if i["name"] == "lan0").pop("lldp"))


def t_bond():
    "two ports joined with LACP carry a network and a VLAN, and survive the loss of one"
    for k in (1, 2):
        sh(f"ip link add trunk{k} netns fw type veth peer name bp{k} netns lan")
    sh("ip link add sw type bond mode 802.3ad miimon 100 lacp_rate fast", "lan")
    for k in (1, 2):
        sh(f"ip link set bp{k} down; ip netns exec lan ip link set bp{k} master sw", "lan")
    sh("ip link set sw up; ip netns exec lan ip addr add 192.168.50.10/24 dev sw; ip netns exec lan ip link add link sw name sw60 type vlan id 60; ip netns exec lan ip link set sw60 up; ip netns exec lan ip addr add 192.168.60.10/24 dev sw60", "lan")
    def f(c):
        c["interfaces"] += [{"name": f"trunk{k}", "type": "ethernet", "mode": "none"} for k in (1, 2)]
        c["interfaces"] += [{"name": "agg", "type": "bond", "members": ["trunk1", "trunk2"], "mode": "static", "addresses": ["192.168.50.1/24"]},
                            {"name": "agg60", "type": "vlan", "parent": "agg", "vlanId": 60, "mode": "static", "addresses": ["192.168.60.1/24"]}]
        c["zones"].append({"name": "servers", "interfaces": ["agg", "agg60"], "access": ["ping"]})
    commit(f)
    n = run_networkd()
    try:
        wait(lambda: pings("lan", "192.168.50.1") and pings("lan", "192.168.60.1"), "traffic on the bond", 40)
        state = sh("cat /proc/net/bonding/agg", "fw").stdout
        assert "802.3ad" in state and "Number of ports: 2" in state, state
        sh("ip link set bp1 down", "lan")
        wait(lambda: pings("lan", "192.168.50.1") and pings("lan", "192.168.60.1"), "traffic on the other port", 10)
    finally:
        n.terminate()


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
    """Runs a certificate authority on the outside that kvguardd trusts."""
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=pebble -addext subjectAltName=IP:203.0.113.1 -keyout {tmp}/pebble.key -out {tmp}/pebble.pem")
    json.dump({"pebble": {"listenAddress": "203.0.113.1:14000", "managementListenAddress": "203.0.113.1:15000", "certificate": f"{tmp}/pebble.pem", "privateKey": f"{tmp}/pebble.key",
                          "httpPort": 80, "tlsPort": 443, "ocspResponderURL": "", "externalAccountBindingRequired": False}}, open(f"{tmp}/pebble.json", "w"))
    os.environ.update(SSL_CERT_FILE=f"{tmp}/pebble.pem", PEBBLE_VA_NOSLEEP="1", PEBBLE_AUTHZREUSE="0")
    os.makedirs("/etc/netns/wan", exist_ok=True)
    open("/etc/netns/wan/hosts", "w").write("203.0.113.2 www.example.test app.example.test tls.example.test\n")
    # kvguardd looks for the records that it adds. dnszone.py answers during that test.
    os.makedirs("/etc/netns/fw", exist_ok=True)
    open("/etc/netns/fw/resolv.conf", "w").write("nameserver 203.0.113.1\n")
    if os.path.exists(f"{bins}/kvguard-dnsproof"):
        os.makedirs(f"{tmp}/root/usr/lib/kvguard", exist_ok=True)
        shutil.copy(f"{bins}/kvguard-dnsproof", f"{tmp}/root/usr/lib/kvguard/")


def start_proxy():
    """Runs the proxy the way its unit does, with the generated file."""
    d = f"{tmp}/proxy"
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(f"{tmp}/root/etc/kvguard/generated", d)
    os.makedirs("/run/kvguard-proxy", exist_ok=True)
    cfg = open(f"{d}/haproxy.cfg").read().replace("/etc/kvguard/generated", d).replace("/var/lib/kvguard/certificates", f"{tmp}/state/certificates").replace("/var/lib/kvguard/visitors.map", f"{tmp}/state/visitors.map")
    open(f"{d}/haproxy.cfg", "w").write(cfg)
    ports = [w.split(":::")[1].split()[0] for w in cfg.splitlines() if "bind :::" in w]
    p = spawn(["haproxy", "-W", "-f", f"{d}/haproxy.cfg"], "fw", "haproxy")
    missing = lambda: [n for n in ports if f":{n} " not in sh("ss -ltn", "fw").stdout]
    try:
        wait(lambda: not missing(), "the proxy", 30)
    except RuntimeError as e:
        raise RuntimeError(f"{e}: nothing on {missing()}, running {p.poll() is None}\n{sh('ss -ltn', 'fw').stdout}")
    return p, ports


def guest_password():
    """A guest signs in with a password on a page with the certificate www."""
    curl = lambda more, port=28007: sh(f"curl -sS -m 5 --cacert {tmp}/roots.pem --resolve www.example.test:{port}:192.168.20.1 {more} https://www.example.test:{port}/", "guest", check=False)
    before = api("GET", "/config/running")
    def f(c):
        c["users"].append({"name": "visitor"})
        c["guestAccess"] = {"enabled": True, "zones": ["guest"], "methods": ["user"], "users": ["visitor"], "certificate": "www"}
        c["policies"].insert(0, {"name": "visitors", "from": "guest", "to": "outside", "users": ["visitor"], "services": ["any-port"], "action": "allow"})
        c["services"] = (c.get("services") or []) + [{"name": "any-port", "protocol": "tcp", "ports": ["8080"]}]
        # An earlier test may have left a relay here instead.
        c["dhcp"] = [d for d in c["dhcp"] if d["interface"] != "guest20"] + [{"interface": "guest20", "start": "192.168.20.100", "end": "192.168.20.110"}]
        c["dhcpRelay"] = [r for r in c.get("dhcpRelay") or [] if r["interface"] != "guest20"]
    commit(f)
    api("POST", "/users/visitor/password", {"password": "a long password"})
    wait(lambda: "Sign in" in curl("").stdout, "the page with TLS")
    assert "Location: https://www.example.test:28007/" in sh("curl -sS -m 5 -i http://203.0.113.1/", "guest").stdout
    conf = generated("dnsmasq.conf")
    assert "host-record=www.example.test,192.168.20.1" in conf and "114,https://www.example.test:28007/api" in conf
    sign = lambda p: curl(f"-d method=user -d user=visitor --data-urlencode 'password={p}'").stdout
    assert "not correct" in sign("wrong password") and not reaches("guest", "203.0.113.1", 8080)
    sign("a long password")
    wait(lambda: reaches("guest", "203.0.113.1", 8080), "the policy for the user")
    assert any(d.get("user") == "visitor" for d in api("GET", "/status/devices"))
    def off(c): c["users"][-1]["disabled"] = True
    commit(off)
    wait(lambda: "Sign in" in curl("").stdout and not reaches("guest", "203.0.113.1", 80, timeout=1) or reaches("guest", "203.0.113.1", 80) and not reaches("guest", "203.0.113.1", 8080), "the end of the user")
    def undo(c):
        c.pop("guestAccess")
        for k in ("users", "policies", "services", "dhcp", "dhcpRelay"):
            c.pop(k, None)
            if k in before:
                c[k] = before[k]
    commit(undo)


def t_published():
    "certificates arrive and published services answer only whom they should"
    global fwd
    zone = spawn([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "dnszone.py"), "203.0.113.1", "203.0.113.2"], "wan", "dnszone")
    wait(lambda: reaches("wan", "203.0.113.1", 5380), "the DNS server")
    spawn([args.pebble, "-config", f"{tmp}/pebble.json", "-strict", "-dnsserver", "203.0.113.1:53"], "wan", "pebble")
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
    guest_password()
    untouched = api("GET", "/config/running")

    # The other ways to prove a name: port 443, and a DNS record.
    def others(c):
        c["certificates"] += [{"name": "tls", "domains": ["tls.example.test"], "challenge": "tls-alpn", "zone": "outside"},
                              {"name": "all", "domains": ["example.test", "*.example.test"], "challenge": "dns", "dnsAccount": "own"}]
        c["dnsAccounts"] = [{"name": "own", "provider": "httpreq", "settings": [{"name": "httpreq-endpoint", "value": "http://203.0.113.1:5380"}, {"name": "httpreq-username", "value": "fw"}, {"name": "httpreq-password", "secret": "a secret"}]}]
    commit(others)
    assert api("GET", "/config/running")["dnsAccounts"][0]["settings"][2]["secret"] == "********"
    for n in ("tls", "all"):
        wait(lambda: state(n)["state"] == "valid" or state(n).get("error") and print("     ", state(n)), f"the certificate {n}", 60)
    assert "[]" in sh("curl -s http://203.0.113.1:5380/", "wan").stdout.replace(" ", ""), "the record is still there"
    assert not reaches("wan", "203.0.113.2", 443, timeout=1), "port 443 stays open"

    # A certificate that someone brings, with the files in any order.
    sh(f"""cd {tmp} && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 9 -subj /CN=own-authority -addext keyUsage=critical,keyCertSign -keyout ca.key -out ca.pem
openssl req -newkey rsa:2048 -nodes -subj /CN=own -keyout own.key -out own.csr
printf 'subjectAltName=DNS:own.example.test\\nauthorityKeyIdentifier=keyid\\n' >own.ext && openssl x509 -req -in own.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 9 -extfile own.ext -out own.pem
cat ca.pem >>roots.pem""")
    text = lambda n: open(f"{tmp}/{n}").read()
    problems = edit(lambda c: c["certificates"].append({"name": "own", "domains": [], "challenge": "upload", "chain": text("ca.pem") + text("own.pem"), "key": text("ca.key").replace("\n", " ")}))["problems"]
    assert not problems, problems  # the key of the authority fits its own certificate
    def own(c):
        c["certificates"][-1]["key"] = text("own.key")
    commit(own)
    assert (state("own")["state"], state("own")["uploaded"], state("own")["domains"]) == ("valid", True, ["own.example.test"]), state("own")
    api("POST", "/certificates/own/renew", want=(409,))

    # Another account with its own kind of key, an authority of the firewall itself, and one of a company.
    def sources(c):
        c["authorities"] = [{"name": "second", "type": "acme", "directory": "https://203.0.113.1:14000/dir", "acceptTerms": True}, {"name": "home", "type": "own"}]
        c["certificates"] += [{"name": "rsa", "domains": ["rsa.example.test"], "challenge": "http", "zone": "outside", "authority": "second", "keyType": "rsa2048"},
                              {"name": "nas", "domains": ["nas.example.test"], "challenge": "own-authority", "authority": "home"},
                              {"name": "office", "domains": ["office.example.test"], "challenge": "request"}]
    commit(sources)
    assert state("nas")["state"] == "valid" and state("office")["state"] == "waiting", (state("nas"), state("office"))
    wait(lambda: state("rsa")["state"] == "valid", "the certificate of the second account", 60)
    assert len([f for f in os.listdir(f"{tmp}/state/certificates") if f.startswith("account-")]) == 2
    open(f"{tmp}/home.pem", "w").write(api_text("/authorities/home/pem"))
    open(f"{tmp}/office.csr", "w").write(api_text("/certificates/office/request"))
    sh(f"cd {tmp} && cat home.pem >>roots.pem && printf 'subjectAltName=DNS:office.example.test\\nauthorityKeyIdentifier=keyid\\n' >office.ext && openssl x509 -req -in office.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 9 -extfile office.ext -out office.pem")
    commit(lambda c: named(c["certificates"], "office").update(chain=text("office.pem")))
    assert (state("office")["state"], state("office")["domains"]) == ("valid", ["office.example.test"]), state("office")
    before = state("www")["expires"]
    time.sleep(1)
    api("POST", "/certificates/nas/revoke", want=(409,))
    api("POST", "/certificates/www/revoke", want=(202,))
    wait(lambda: state("www")["state"] == "valid" and state("www")["expires"] != before, "a new certificate after the revoked one", 30)

    def publish(c):
        c["addresses"] += [{"name": "guests", "type": "dynamic"}, {"name": "pool", "type": "dynamic"}]
        c["certificates"].append({"name": "app", "domains": ["app.example.test"], "challenge": "http", "zone": "outside"})
        servers = [{"name": "one", "address": "192.168.1.10", "port": 8081}, {"name": "two", "address": "192.168.1.10", "port": 8082}]
        c["serverPools"] = [{"name": "web", "servers": servers, "healthSeconds": 1, "healthPath": "/health", "balance": "round-robin"},
                            {"name": "first", "servers": servers[:1]}, {"name": "raw", "servers": [{"name": "pool", "address": "pool", "port": 80}]}]
        c["services"] += [{"name": f"port-{n}", "protocol": "tcp", "ports": [str(n)]} for n in (443, 8088, 2525)]
        www = {"pool": "web", "mode": "https", "certificate": "www", "hostNames": ["www.example.test"]}
        https = {"services": ["port-443"], "action": "allow"}
        c["policies"][:0] = [
            {**https, "name": "www", "from": "outside", "sendTo": {**www, "redirectHttp": True}},
            {**https, "name": "www-inside", "from": "inside", "sendTo": {**www, "redirectHttp": True}},
            {**https, "name": "admin", "from": "outside", "sources": ["guests"], "sendTo": {**www, "path": "/admin"}},
            {**https, "name": "app", "from": "outside", "sources": ["guests"], "sendTo": {**www, "certificate": "app", "hostNames": ["app.example.test"]}},
            {**https, "name": "own", "from": "outside", "sendTo": {**www, "certificate": "own", "hostNames": ["own.example.test"]}},
            {**https, "name": "nas", "from": "outside", "sendTo": {**www, "certificate": "nas", "hostNames": ["nas.example.test"]}},
            {**https, "name": "office", "from": "outside", "sendTo": {**www, "certificate": "office", "hostNames": ["office.example.test"]}},
            {"name": "private", "from": "inside", "services": ["port-8088"], "action": "allow", "sendTo": {"pool": "first", "mode": "http"}},
            {"name": "raw", "from": "outside", "sources": ["guests"], "services": ["port-2525"], "action": "allow", "sendTo": {"pool": "raw", "mode": "tcp"}}]
    api_draft = edit(publish)
    assert not api_draft["problems"], api_draft["problems"]
    api("POST", "/config/commit", {"revision": api_draft["revision"]})
    proxy, ports = start_proxy()
    try:
        # Now port 80 belongs to the proxy, which passes the authority on.
        api("POST", "/certificates/app/renew", want=(202,))
        wait(lambda: state("app")["state"] == "valid", "a certificate through the proxy", 30)
        before = state("tls")["expires"]
        time.sleep(1)
        api("POST", "/certificates/tls/renew", want=(202,))
        wait(lambda: state("tls")["state"] == "valid" and state("tls")["expires"] != before, "a certificate through the proxy on port 443", 30)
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

        got = fetch("wan", "https://443/", "own.example.test", "203.0.113.2")
        assert got[0] == 200, ("the uploaded certificate is not used", got)
        for n in ("nas", "office"):
            got = fetch("wan", "https://443/", n + ".example.test", "203.0.113.2")
            assert got[0] == 200, (n, got)
            assert [f"policies {n} sendTo certificate"] == [u for u in state(n)["usedIn"] if u.startswith("policies")], state(n)

        # Inside, the same name works, and the web interface stays where it was.
        assert fetch("lan", "https://443/", "www.example.test", "203.0.113.2")[0] == 200
        assert "self-signed" in fetch("lan", "https://4443/", "www.example.test", "192.168.1.1")[2], "the web interface is gone"

        # Zones and address objects decide.
        assert fetch("lan", "http://8088/", "any", "192.168.1.1")[0] == 200
        assert not reaches("wan", "203.0.113.2", 8088) and not reaches("guest", "192.168.20.1", 8088)
        assert not any(reaches("wan", "203.0.113.2", p, timeout=1) for p in ports), "a private port is open"
        assert fetch("wan", "https://443/", "app.example.test", "203.0.113.2")[0] == 403
        for path in ("admin", "admin/x", "%61dmin/x", "/admin", "./admin/x", "admin;a/x"):
            assert fetch("wan", "https://443/" + path, "www.example.test", "203.0.113.2")[0] == 403, path + " passes by the rule for /admin"
        assert fetch("wan", "https://443/administration", "www.example.test", "203.0.113.2")[0] == 200
        assert not reaches("wan", "203.0.113.2", 2525, timeout=1)
        api("POST", "/objects/guests/entries", {"add": ["203.0.113.1"]})
        proxy.terminate(); proxy.wait(); proxy, _ = start_proxy()
        assert fetch("wan", "https://443/", "app.example.test", "203.0.113.2")[0] == 200
        assert seen_as("wan", "203.0.113.2", 2525) == "192.168.1.1", "tcp is not passed on"

        # A reverse proxy with routes, a certificate that follows from the name, and HTTP/3.
        def site(c):
            c["reverseProxies"] = [{"name": "site", "pool": "web", "hostNames": ["tls.example.test"], "http3": True, "responseHeaders": [{"name": "X-Site", "value": "{host}"}], "routes": [
                {"name": "api", "path": "/api", "pool": "first", "rewrite": "/v1"},
                {"name": "off", "path": "/off", "action": "respond", "status": 503, "text": "Maintenance"}]}]
            c["policies"].insert(0, {"name": "site", "from": "outside", "services": ["port-443"], "action": "allow", "sendTo": {"reverseProxy": "site"}})
        commit(site)
        proxy.terminate(); proxy.wait(); proxy, _ = start_proxy()
        ask = lambda path: fetch("wan", "https://443" + path, "tls.example.test", "203.0.113.2")
        got = [ask("/api/x?y") for _ in range(2)]
        assert [(json.loads(x[2])["server"], json.loads(x[2])["path"]) for x in got] == [("one", "/v1/x?y")] * 2, got
        assert got[0][1].get("X-Site", got[0][1].get("x-site")) == "tls.example.test", got
        assert ask("/off")[0] == 503 and ask("/")[0] == 200
        # A QUIC server answers a version that nobody has with the list of its own.
        quic = "import socket,os\ns=socket.socket(type=socket.SOCK_DGRAM); s.settimeout(3); s.connect(('203.0.113.2',443))\ns.send(bytes([0xc0,0x1a,0x2a,0x3a,0x4a,8])+os.urandom(8)+bytes([8])+os.urandom(8)+bytes(1200)); b=s.recv(2000); print(b[1:5]==bytes(4) and bytes([0,0,0,1]) in b)"
        r = subprocess.run(["ip", "netns", "exec", "wan", sys.executable, "-c", quic], capture_output=True, text=True)
        assert r.stdout.strip() == "True", r
        assert subprocess.run(["ip", "netns", "exec", "lan", sys.executable, "-c", quic.replace("203.0.113.2", "192.168.1.1")], capture_output=True).returncode, "HTTP/3 in another zone"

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

    commit(lambda c: (c.clear(), c.update(untouched), c.pop("certificates"), c.pop("authorities", None)))
    zone.terminate()
    assert not os.path.exists(f"{tmp}/root/etc/kvguard/generated/haproxy.cfg")
    assert not reaches("wan", "203.0.113.2", 80, timeout=1)


def t_load_balancer():
    "a load balancer keeps visitors on their server, drains servers, tells servers who visits, and shows a page when all are down"
    before = api("GET", "/config/running")
    one, two = web_server("lan", 8081, "one"), web_server("lan", 8082, "two")
    # Two servers that answer with their name and the address in the PROXY header.
    code = ("import socket,struct,sys\n"
            "s=socket.create_server(('',int(sys.argv[1])))\n"
            "while True:\n"
            " c,_=s.accept(); c.settimeout(2)\n"
            " try:\n"
            "  b=c.recv(200); n=12\n"
            "  a=(socket.inet_ntoa(b[16:20]) if b[13]>>4==1 else socket.inet_ntop(socket.AF_INET6,b[16:32])) if b[:12]==b'\\r\\n\\r\\n\\0\\r\\nQUIT\\n' and b[12]&15 else 'check'\n"
            "  c.sendall((sys.argv[1]+' '+a+'\\n').encode())\n"
            " except (OSError,IndexError): pass\n"
            " c.close()\n")
    plain = [spawn([sys.executable, "-c", code, str(p)], "lan", f"plain{p}") for p in (9001, 9002)]
    def publish(c):
        at = lambda name, port, **more: {"name": name, "address": "192.168.1.10", "port": port, **more}
        c["serverPools"] = (c.get("serverPools") or []) + [
            {"name": "site", "servers": [at("one", 8081, maxConnections=20), at("two", 8082)], "balance": "least-connections", "persistence": "cookie", "persistenceName": "node",
             "healthType": "http", "healthPath": "/health", "healthText": "server", "healthSeconds": 1, "healthFall": 1, "healthRise": 1, "retries": 1, "errorPage": "<h1>Back \"soon\"</h1>"},
            {"name": "plain", "servers": [at("a", 9001), at("b", 9002)], "balance": "round-robin", "persistence": "source", "proxyProtocol": "v2", "healthSeconds": 1}]
        c["services"] = (c.get("services") or []) + [{"name": "site", "protocol": "tcp", "ports": ["8088"]}, {"name": "plain", "protocol": "tcp", "ports": ["2525"]}]
        for n, mode in (("site", "http"), ("plain", "tcp")):
            c["policies"].append({"name": n, "from": "outside", "services": [n], "action": "allow", "sendTo": {"pool": n, "mode": mode}})
    commit(publish)
    proxy, _ = start_proxy()
    def visit(cookie=None):
        status, headers, body = fetch("wan", "http://8088/", "any", "203.0.113.2", {"Cookie": cookie} if cookie else {})
        assert status == 200, (status, body)
        return json.loads(body)["server"], next((v.split(";")[0] for k, v in headers.items() if k.lower() == "set-cookie"), None)
    status = lambda: api("GET", "/status/load-balancers")
    backend = lambda n: next(b for b in status()["backends"] if b["name"] == n)
    states = lambda n="site": {s["name"]: s["state"] for s in backend(n)["servers"]}
    try:
        wait(lambda: states() == {"one": "up", "two": "up"}, "the health checks")
        cookies = dict(visit() for _ in range(6))
        assert set(cookies) == {"one", "two"} and cookies["one"].startswith("node="), cookies
        assert {visit(cookies["one"])[0] for _ in range(4)} == {"one"}, "the cookie does not count"

        # Each visitor by address has one server, also after the proxy read a new configuration.
        ask = lambda: sh("nc -w 2 203.0.113.2 2525", "wan", check=False).stdout.split()
        first = ask()
        assert first[1].replace("::ffff:", "") == "203.0.113.1", first
        proxy.send_signal(signal.SIGUSR2)
        time.sleep(2)
        assert {ask()[0] for _ in range(4)} == {first[0]}, "the visitor lost their server"

        # Draining keeps visitors and takes no new ones.
        turn = lambda state: api("PUT", "/load-balancers/site/servers/one", {"state": state})
        turn("drain")
        proxy.terminate(); proxy.wait(); proxy, _ = start_proxy()
        assert states() == {"one": "draining", "two": "up"}, states()
        assert {visit()[0] for _ in range(4)} == {"two"} and visit(cookies["one"])[0] == "one"
        turn("off")
        proxy.terminate(); proxy.wait(); proxy, _ = start_proxy()
        assert states() == {"one": "disabled", "two": "up"} and visit(cookies["one"])[0] == "two", states()
        api("PUT", "/load-balancers/site/servers/three", {"state": "off"}, want=(404,))

        # Nothing works any more.
        two.terminate()
        wait(lambda: states()["two"] == "down", "the failed check")
        code, _, body = fetch("wan", "http://8088/", "any", "203.0.113.2")
        assert code == 503 and body == '<h1>Back "soon"</h1>', (code, body)
        st, b = status(), backend("site")
        front = next(f for f in st["frontends"] if f["port"] == 8088)
        assert st["running"] and front["up"] and front["zone"] == "outside" and front["services"] == ["site"] and front["totalConnections"] > 0, front
        assert b["pool"] == "site" and b["answers"]["serverError"] >= 1 and next(s for s in b["servers"] if s["name"] == "two")["check"], b
        assert wait(lambda: [p for p in api("GET", "/status/history?range=hour")["published"] if p["name"] == "site" and max(p["up"], default=-1) >= 0], "the measurements", 40)
    finally:
        proxy.terminate(); proxy.wait(); one.terminate(); two.terminate()
        for p in plain:
            p.terminate()
        commit(lambda c: (c.clear(), c.update(before)))


def t_visitors():
    "visitors sign in at the firewall before they reach a published server, and only those who may enter get there"
    web = web_server("lan", 8081, "one")
    password = "correct horse battery"
    def publish(c):
        c["users"] += [{"name": "ann", "password": password}, {"name": "bob", "password": password}]
        c["groups"] = (c.get("groups") or []) + [{"name": "readers", "members": ["ann"]}]
        c["certificates"] = [{"name": "sites", "domains": ["wiki.example.test", "photos.example.test", "login.example.test"], "challenge": "http", "zone": "outside"}]
        c["acme"] = {"directory": "https://203.0.113.1:14000/dir", "acceptTerms": True}
        c["serverPools"] = [{"name": "site", "servers": [{"name": "one", "address": "192.168.1.10", "port": 8081}]}]
        c["services"] = (c.get("services") or []) + [{"name": "sites", "protocol": "tcp", "ports": ["443"]}]
        c["signIn"] = {**(c.get("signIn") or {}), "visitorHost": "login.example.test"}
        for n, more in (("wiki", {"users": ["readers"]}), ("photos", {})):
            c["policies"].append({"name": n, "from": "outside", "services": ["sites"], "action": "allow", **more,
                                  "sendTo": {"pool": "site", "certificate": "sites", "hostNames": [n + ".example.test"]},
                                  "signIn": {"enabled": True, "openPaths": ["/hook"]}})
    before = api("GET", "/config/running")
    commit(publish)
    proxy, _ = start_proxy()

    def curl(who, url, *more):
        """Returns the status, the address at the end and the body, as a browser with cookies of its own."""
        r = subprocess.run(["ip", "netns", "exec", "wan", "curl", "-sSk", "-m", "10", "-L", *([] if "Accept: application/json" in more else ["-H", "Accept: text/html"]), "-b", f"{tmp}/{who}.jar", "-c", f"{tmp}/{who}.jar",
                            "--connect-to", "::203.0.113.2:443", "-w", "\n%{http_code} %{url_effective}", *more, url], capture_output=True, text=True)
        body, _, last = r.stdout.rpartition("\n")
        status, _, at = last.partition(" ")
        return int(status or 0), at, body + r.stderr
    def sign_in(who, url, word=password):
        status, at, body = curl(who, url)
        assert status == 200 and at.startswith("https://login.example.test/.ngfw/sign-in"), (status, at, body[-300:])
        hidden = {k: html.unescape(v) for k, v in re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', body)}
        fields = [x for k, v in {**hidden, "user": who, "password": word}.items() for x in ("--data-urlencode", f"{k}={v}")]
        return curl(who, "https://login.example.test/.ngfw/sign-in", *fields)
    seen = lambda body: {k.lower(): v for k, v in json.loads(body)["headers"].items()}
    try:
        # Without signing in nothing but the open path gets to the server.
        for more in (("-H", "Accept: application/json"), ("-d", "x=1")):
            got = curl("nobody", "https://wiki.example.test/", *more)
            assert got[0] == 401, (more, got)
        status, _, body = curl("nobody", "https://wiki.example.test/hook/1", "-H", "X-Forwarded-User: ann")
        assert status == 200 and "x-forwarded-user" not in seen(body), body
        assert "not correct" in sign_in("ann", "https://wiki.example.test/", "wrong password")[2]

        # The visitor gets back to the page they asked for, and the server
        # learns who it is but never sees the cookie.
        status, at, body = sign_in("ann", "https://wiki.example.test/page?x=1&y=2")
        assert status == 200 and at == "https://wiki.example.test/page?x=1&y=2", (status, at, body[-300:])
        assert json.loads(body)["path"] == "/page?x=1&y=2" and seen(body)["x-forwarded-user"] == "ann" and "ngfw" not in body, body
        assert seen(curl("ann", "https://wiki.example.test/", "-H", "X-Forwarded-User: admin")[2])["x-forwarded-user"] == "ann"
        # One sign-in opens the other server too.
        status, at, body = curl("ann", "https://photos.example.test/")
        assert status == 200 and at == "https://photos.example.test/" and seen(body)["x-forwarded-user"] == "ann", (status, at, body[-300:])
        # Someone else signs in, but may only see the photos.
        status, _, body = sign_in("bob", "https://photos.example.test/")
        assert status == 200 and seen(body)["x-forwarded-user"] == "bob", body
        status, at, body = curl("bob", "https://wiki.example.test/")
        assert status == 403 and "may not open" in body, (status, at, body)
        assert {v["user"] for v in api("GET", "/status/visitors")} == {"ann", "bob"}
        assert not reaches("wan", "203.0.113.2", 28015, timeout=1), "the page is open without the proxy"

        # Who signed in stays so over a restart of the proxy.
        proxy.terminate(); proxy.wait(); proxy, _ = start_proxy()
        assert seen(curl("ann", "https://wiki.example.test/")[2])["x-forwarded-user"] == "ann"
        # Leaving the group, or being signed out, counts at once.
        commit(lambda c: next(g for g in c["groups"] if g["name"] == "readers").update(members=["bob"]))
        wait(lambda: curl("ann", "https://wiki.example.test/")[0] == 403, "the change of the group")
        assert curl("ann", "https://photos.example.test/")[0] == 200
        wait(lambda: curl("bob", "https://wiki.example.test/")[0] == 200, "the new member")
        api("DELETE", "/status/visitors/bob")
        wait(lambda: "/.ngfw/sign-in" in curl("bob", "https://photos.example.test/")[1], "the sign-out")
        assert {v["user"] for v in api("GET", "/status/visitors")} == {"ann"}
    finally:
        proxy.terminate(); proxy.wait(); web.terminate()
        d = api("GET", "/config/draft")
        api("POST", "/config/commit", {"revision": api("PUT", "/config/draft", {"revision": d["revision"], "config": before})["revision"]})


def t_portal():
    "users sign in to the SSL VPN portal with a second factor and open only what is theirs, never the firewall"
    web = web_server("lan", 8081, "one")
    password = "correct horse battery"
    site = {"address": "192.168.1.10", "port": 8081}
    def publish(c):
        c["users"] += [{"name": "pia", "password": password}, {"name": "paul", "password": password, "access": ["vpn"]}]
        c["groups"] = (c.get("groups") or []) + [{"name": "staff", "members": ["pia", "paul"]}]
        c["certificates"] = [{"name": "portal", "domains": ["vpn.example.test", "wiki.vpn.example.test", "secret.vpn.example.test"], "challenge": "http", "zone": "outside"}]
        c["acme"] = {"directory": "https://203.0.113.1:14000/dir", "acceptTerms": True}
        c["portal"] = {"enabled": True, "hostName": "vpn.example.test", "certificate": "portal", "from": ["outside"], "title": "Example"}
        c["portalApps"] = [{"name": "wiki", "label": "Our wiki", "users": ["staff"], **site}, {"name": "secret", **site}]
    before = api("GET", "/config/running")
    commit(publish)
    portal = spawn([f"{bins}/kvguard-portal", "-socket", f"{tmp}/run/portal.sock", "-ssh", f"{tmp}/run/bastion.sock", "-recordings", f"{tmp}/portal-recordings", "-web", f"{os.path.dirname(os.path.abspath(__file__))}/../../web/portal"], "fw", "portal")
    proxy, _ = start_proxy()

    def curl(who, url, *more):
        """Returns the status, the address at the end and the body, as a browser with cookies of its own."""
        r = subprocess.run(["ip", "netns", "exec", "wan", "curl", "-sSk", "-m", "10", "-L", *([] if "Accept: application/json" in more else ["-H", "Accept: text/html"]), "-b", f"{tmp}/p-{who}.jar", "-c", f"{tmp}/p-{who}.jar",
                            "--connect-to", "::203.0.113.2:443", "-w", "\n%{http_code} %{url_effective}", *more, url], capture_output=True, text=True)
        body, _, last = r.stdout.rpartition("\n")
        status, _, at = last.partition(" ")
        return int(status or 0), at, body + r.stderr
    home = "https://vpn.example.test/"
    def sign_in(who, url):
        status, at, body = curl(who, url)
        assert status == 200 and at.startswith(home + ".ngfw/sign-in"), (status, at, body[-300:])
        hidden = {k: html.unescape(v) for k, v in re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', body)}
        return curl(who, home + ".ngfw/sign-in", *[x for k, v in {**hidden, "user": who, "password": word}.items() for x in ("--data-urlencode", f"{k}={v}")])
    def code(secret):
        n = hmac.new(base64.b32decode(secret + "=" * (-len(secret) % 8)), struct.pack(">Q", int(time.time()) // 30), "sha1").digest()
        return f"{(struct.unpack('>I', n[n[-1] & 15:][:4])[0] & 0x7fffffff) % 10**6:06d}"
    page = lambda who: curl(who, home + "api/page", "-H", "Accept: application/json")
    word = password
    try:
        wait(lambda: api("GET", "/status/portal")["running"], "the portal", 30)
        # Nobody sees anything without signing in.
        assert page("nobody")[0] == 401
        assert curl("nobody", "https://wiki.vpn.example.test/", "-H", "Accept: application/json")[0] == 401
        # A password alone only leads to setting up the second factor.
        status, at, body = sign_in("pia", "https://wiki.vpn.example.test/page?x=1")
        secret = re.search(r"\b[A-Z2-7]{32}\b", body)
        assert status == 200 and secret, (status, at, body[-500:])
        assert page("pia")[0] == 401
        status, at, body = curl("pia", home + ".ngfw/second-factor", "--data-urlencode", "code=" + code(secret[0]))
        assert status == 200, (status, at, body[-500:])
        got = page("pia")
        assert got[0] == 200, got
        got = json.loads(got[2])
        assert got["user"] == "pia" and got["title"] == "Example" and [(a["label"], a["link"]) for a in got["apps"]] == [("Our wiki", "https://wiki.vpn.example.test/")], got
        # The same sign-in opens the website, which learns who it is and sees no cookie.
        status, at, body = curl("pia", "https://wiki.vpn.example.test/page?x=1")
        assert status == 200 and at == "https://wiki.vpn.example.test/page?x=1", (status, at, body[-300:])
        h = {k.lower(): v for k, v in json.loads(body)["headers"].items()}
        assert h["x-forwarded-user"] == "pia" and "ngfw" not in body and "x-portal-token" not in h, body
        # Not what is for others, and not a kind of access that the user lacks.
        assert curl("pia", "https://secret.vpn.example.test/")[0] == 403
        status, _, body = sign_in("paul", home)
        assert status == 422 and "nothing here is for you" in body.lower() and page("paul")[0] == 401, (status, body[-500:])
        # The name of the portal never shows the API of the firewall, and the service
        # behind it is not open.
        assert curl("pia", home + "api/v1/status/system", "-H", "Accept: application/json")[0] == 404
        assert not reaches("wan", "203.0.113.2", 28019, timeout=1), "the service is open without the proxy"
        assert [(u["user"], u["apps"]) for u in api("GET", "/status/portal")["users"]] == [("pia", 1)]
        # An address of the firewall is refused.
        d = api("GET", "/config/draft")
        own = json.loads(json.dumps(d["config"])); own["portalApps"][0]["address"] = "192.168.1.1"
        d = api("PUT", "/config/draft", {"revision": d["revision"], "config": own})
        try:
            api("POST", "/config/commit", {"revision": d["revision"]})
            raise AssertionError("an address of the firewall itself is accepted")
        except RuntimeError:
            pass
        # Losing access counts at once.
        d = api("GET", "/config/draft")
        api("PUT", "/config/draft", {"revision": d["revision"], "config": api("GET", "/config/running")})
        commit(lambda c: next(g for g in c["groups"] if g["name"] == "staff").update(members=["paul"]))
        wait(lambda: curl("pia", "https://wiki.vpn.example.test/")[0] == 403, "the change of the group")
        assert page("pia")[0] in (401, 403)
        commit(lambda c: next(g for g in c["groups"] if g["name"] == "staff").update(members=["pia"]))
        wait(lambda: page("pia")[0] == 200, "the return to the group")
        api("DELETE", "/status/visitors/pia")
        wait(lambda: page("pia")[0] == 401, "the sign-out")
    finally:
        proxy.terminate(); proxy.wait(); portal.terminate(); web.terminate()
        d = api("GET", "/config/draft")
        api("POST", "/config/commit", {"revision": api("PUT", "/config/draft", {"revision": d["revision"], "config": before})["revision"]})


def t_webfirewall():
    "attacks on a published service are stopped, normal requests arrive, and the service survives without the inspection"
    web = web_server("lan", 8081, "one")
    before = api("GET", "/config/running")
    def publish(c):
        c["serverPools"] = [{"name": "web", "servers": [{"name": "one", "address": "192.168.1.10", "port": 8081}]}]
        c["services"].append({"name": "port-80", "protocol": "tcp", "ports": ["80"]})
        site = lambda name, **more: {"name": name, "from": "outside", "services": ["port-80"], "action": "allow", "sendTo": {"pool": "web", "mode": "http", "hostNames": [name + ".test"]}, **more}
        c["policies"][:0] = [site("shop", webFirewall={"mode": "block"}), site("watched", webFirewall={"mode": "detect"}), site("open")]
    commit(publish)
    os.makedirs(f"{tmp}/root/run/kvguard-webfirewall", exist_ok=True)
    def inspect():
        p = spawn([f"{bins}/kvguard-webfirewall", "-config", f"{tmp}/root/etc/kvguard/generated/webfirewall.json", "-socket", f"{tmp}/root/run/kvguard-webfirewall/control.sock"], "fw", "webfirewall")
        wait(lambda: api("GET", "/status/web-firewall")["running"], "the inspection", 30)
        return p
    inspection = inspect()
    proxy, _ = start_proxy()
    get = lambda host, path="/", **h: fetch("wan", "http://80" + path, host, "203.0.113.2", h)
    attack = "/item?id=1%27%20UNION%20SELECT%20password%20FROM%20users%20--%20"
    count = lambda n: next(x for x in api("GET", "/status/web-firewall")["services"] if x["name"] == n)
    try:
        # The server sees the same as without the inspection. A visitor cannot
        # choose the service or the address.
        for host in ("shop.test", "open.test"):
            status, _, body = get(host, "/a%2Fb?x=1&y", **{"X-Ngfw-Service": "open", "X-Ngfw-Source": "6.6.6.6", "X-Forwarded-For": "6.6.6.6"})
            assert status == 200, (host, status, body)
            got = json.loads(body); h = {k.lower(): v for k, v in got["headers"].items()}
            assert got["path"] == "/a%2Fb?x=1&y" and h["host"] == host and h["x-forwarded-for"] == "203.0.113.1" and h["x-forwarded-proto"] == "http" and not [k for k in h if "ngfw" in k], got
        assert get("open.test", attack)[0] == 200 and get("watched.test", attack)[0] == 200
        status, _, body = get("shop.test", attack)
        assert status == 403 and "Reference: " in body, (status, body)
        e = wait(lambda: next(iter(api("GET", "/events?kind=web&search=" + body.split()[-1])), None), "the log entry")
        assert (e["action"], e["service"], e["source"], e["request"], e["serverName"]) == ("block", "shop", "203.0.113.1", "GET /item", "shop.test"), e
        assert "id" in [f.get("field") for f in e["findings"]] and "password" not in json.dumps(e), e
        assert wait(lambda: [x["action"] for x in api("GET", "/events?kind=web&search=watched")], "an alert") == ["alert"]
        assert (count("shop")["blocked"], count("watched")["blocked"], count("watched")["suspicious"]) == (1, 0, 1)
        assert not any(reaches("wan", "203.0.113.2", p, timeout=1) for p in (28004, 28005)), "the inspection is open to everyone"

        # An exception for this field lets the request through, without a restart.
        def allow(c):
            c["webFirewall"] = {"profiles": [{"name": "shop", "exceptions": [{"name": "id", "field": "id", "path": "/item"}]}]}
            c["policies"][0]["webFirewall"]["profile"] = "shop"
        commit(allow)
        inspection.send_signal(signal.SIGHUP)
        wait(lambda: get("shop.test", attack)[0] == 200, "the exception")
        assert get("shop.test", attack.replace("/item", "/other"))[0] == 403
        assert count("watched")["inspected"] == 1, "the other service started again"

        # Without the inspection visitors still get their answers, unless that
        # is not wanted.
        inspection.kill(); inspection.wait()
        for _ in range(5):
            assert get("shop.test")[0] == 200, "the service is gone too"
        inspection = inspect()
        wait(lambda: get("shop.test", attack.replace("/item", "/other"))[0] == 403, "the inspection to come back")
        commit(lambda c: c["webFirewall"].update(onFailure="deny"))
        proxy.terminate(); proxy.wait(); proxy, _ = start_proxy()
        wait(lambda: get("shop.test")[0] == 200, "the inspection")
        inspection.kill(); inspection.wait()
        assert get("shop.test")[0] in (502, 503) and get("open.test")[0] == 200
    finally:
        proxy.terminate(); proxy.wait(); web.terminate()
        if inspection.poll() is None:
            inspection.terminate()
    commit(lambda c: (c.clear(), c.update(before)))
    assert not os.path.exists(f"{tmp}/root/etc/kvguard/generated/webfirewall.json")
    assert not api("GET", "/status/web-firewall")["running"]


def measure(what, streams=(1, 8), seconds=5, engine=None):
    """Prints the speed, and with an engine what it did for that."""
    row = [what]
    for n in streams:
        spawn(["iperf3", "-s", "-1", "-p", "5201"], "wan", "iperf-server")
        wait(lambda: ":5201" in sh("ss -ltn", "wan").stdout, "iperf3", 30)
        before = engine and work(engine)
        r = json.loads(sh(f"iperf3 -c 203.0.113.1 -t {seconds} -P {n} -J", "lan", timeout=60).stdout)["end"]
        row.append(f"{r['sum_received']['bits_per_second'] / 1e9:.2f}")
        if engine:
            user, system, packets, lost = (b - a for a, b in zip(before, work(engine)))
            row.append(f"{packets / 1000:.0f}k packets of {r['sum_received']['bytes'] / max(packets, 1):.0f} bytes, {lost} lost, {user:.1f} s in the engine, {system:.1f} s in the kernel")
    print("| " + " | ".join(row) + " |", flush=True)


def work(p):
    """Seconds in the engine and in the kernel for it, packets, packets lost."""
    f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()
    q = [[int(x) for x in l.split()] for l in sh("cat /proc/net/netfilter/nfnetlink_queue", "fw").stdout.splitlines()]
    tick = os.sysconf("SC_CLK_TCK")
    return int(f[11]) / tick, int(f[12]) / tick, sum(x[7] for x in q), sum(x[5] + x[6] for x in q)


def speed():
    """Prints a table with the speed of each path in Gbit/s."""
    global fwd
    print("| Path | 1 connection | 8 connections |\n| --- | --- | --- |")
    measure("Fast path")
    fwd.terminate(); fwd.wait()
    fwd = start(False)
    wait(ready, "kvguardd", 60)
    measure("Rules for every packet")
    fwd.terminate(); fwd.wait()
    fwd = start(fast)
    wait(ready, "kvguardd", 60)

    # The path of a policy that stops attacks, with the engine as it is installed.
    spawn([sys.executable, "-m", "http.server", "8098", "-d", os.path.dirname(args.rules)], "fw", "signatures")
    wait(lambda: reaches("fw", "127.0.0.1", 8098), "the web server", 30)
    def f(c):
        c["ips"] = {"enabled": True, "sources": [{"name": "test", "url": "http://127.0.0.1:8098/" + os.path.basename(args.rules)}]}
        c["policies"].insert(0, {"name": "speed", "from": "inside", "to": "outside", "action": "allow", "ips": "block"})
    commit(f)
    run, rules = f"{tmp}/root/run/kvguard/ips", f"{tmp}/root/var/cache/kvguard/ips"
    wait(lambda: os.path.exists(rules + "/block.rules"), "the signatures", 60)
    count = sum(1 for l in open(rules + "/block.rules") if l.startswith(("alert", "drop")))
    as_installed = generated("ips-block.yaml").replace("/run/kvguard/ips", run).replace("/var/cache/kvguard/ips", rules)
    print("\n| Inspected path | 1 connection | | 8 connections | |\n| --- | --- | --- | --- | --- |")
    n = min(os.cpu_count(), 32)
    all_of_it = as_installed.replace("  bypass: yes\n", "  bypass: no\n")
    assert all_of_it != as_installed
    for what, conf, program in (
            (f"As installed, {count} signatures", as_installed, suricata),
            ("Everything inspected", all_of_it, suricata),
            ("Everything inspected, large packets cut", all_of_it, ["suricata"]),
            ("Everything inspected, without Hyperscan", all_of_it.replace("mpm-algo: auto", "mpm-algo: ac"), suricata),
            ("Everything inspected, no signatures", all_of_it, suricata + ["-S", "/dev/null"])):
        open(f"{tmp}/speed.yaml", "w").write(conf)
        p = spawn(program + ["-c", f"{tmp}/speed.yaml", "-q", f"100:{99 + n}" if n > 1 else "100", "--runmode", "workers"], "fw", "suricata-block")
        wait(lambda: any(e["mode"] == "block" and e["running"] for e in api("GET", "/status/ips")["engines"]) and len(sh("cat /proc/net/netfilter/nfnetlink_queue", "fw").stdout.splitlines()) >= n, "Suricata", 180)
        time.sleep(1)
        api("DELETE", "/status/connections")
        measure(what, engine=p)
        p.terminate(); p.wait()
        time.sleep(1)
    print("\n" + sh("suricata --build-info | grep -E 'Hyperscan|^Features|version'").stdout)


# Seconds that the long tests take, to give each part about the same.
LONG = {"wifi": 140, "wificlient": 107, "wifiboth": 100, "wifichannels": 60, "cluster": 184, "share": 135, "mobile": 114, "acceleration": 96, "policy_routes": 76, "phones": 66, "going_back": 61, "evpn": 49, "wireguard": 49, "mobile_line": 49,
        "bandwidth": 80, "dns_zones": 60, "ips": 46, "bandwidth_priority": 25, "protocols": 45, "published": 45, "decrypt": 44, "acceleration_speed": 36, "map_e": 35, "map_t": 35, "ups": 34, "ups_network": 80, "capture_vlan": 32, "tunnels": 30, "dns_filter": 30, "ai_gateway": 30, "ai_on_the_way": 20, "time": 70, "behaviour": 60}


# These build on what the one before left behind, so they stay together.
TOGETHER = [("objects", "address_plan", "dynamic"), ("pppoe", "pppoe_full", "prefix")]


def share(part, parts, groups):
    """The tests of one part, which are next to each other in the usual order.
    All parts together have every test once."""
    assert 1 <= part <= parts
    total = sum(LONG.get(n, 15) for g in groups for n in g)
    mine, done = [], 0
    for g in groups:
        size = sum(LONG.get(n, 15) for n in g)
        if int((done + size / 2) * parts / total) == part - 1:
            mine += g
        done += size
    return mine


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
    # Modems are found over D-Bus. The bus of the machine stays out of it.
    os.environ["DBUS_SYSTEM_BUS_ADDRESS"] = f"unix:path={tmp}/bus"
    open(f"{tmp}/bus.conf", "w").write(f"<busconfig><listen>unix:path={tmp}/bus</listen><auth>EXTERNAL</auth><policy context='default'><allow send_destination='*'/><allow receive_sender='*'/><allow own='*'/></policy></busconfig>")
    if shutil.which("dbus-daemon"):
        spawn(["dbus-daemon", "--nofork", f"--config-file={tmp}/bus.conf"], "fw", "dbus")
    fwd = start(fast)
    wait(ready, "kvguardd", 60)
    if args.speed:
        test(t_basic)
        speed()
        sys.exit(1 if failed else 0)
    only = [n for n in args.only.split(",") if n]
    import routing, sdwan
    if args.part:
        groups = [[n[2:]] for n, f in globals().items() if n.startswith("t_") and f is not t_basic]
        for first, *rest in TOGETHER:
            groups = [[first, *rest] if g == [first] else g for g in groups if g[0] not in rest]
        only = share(*map(int, args.part.split("/")), groups + [[t.__name__[2:] for t in routing.tests]] + [[t.__name__[2:]] for t in sdwan.tests])
        print("this part:", ", ".join(only), flush=True)
    for name, t in [(n, f) for n, f in globals().items() if n.startswith("t_")]:  # in the order above
        if only and t is not t_basic and name[2:] not in only:
            continue
        lacks = "flow table" if t in (t_fast, t_capture_vlan, t_pppoe, t_pppoe_full, t_prefix) and not fast else "PPPoE" if t in (t_pppoe, t_pppoe_full, t_prefix) and not os.path.exists("/dev/ppp") else ""
        if t is t_lldp and int(sh("networkctl --version").stdout.split()[1]) < 257:
            lacks = "recent networkctl"
        missing = [b for b in {t_mobile: ("fakemodem",), t_ptp: ("kvguard-ptp",), t_wifi: ("kvguard-wifi",), t_tailscale: ("tailscaled", "testcontrol"), t_cloudflared: ("cloudflared",), t_pangolin: ("newt", "pangolin-standin"), t_ngrok: ("kvguard-ngrok", "ngrok-standin"), t_zerotier: ("zerotier-one", "zerotier-controller"), t_headscale: ("headscale", "tailscaled"), t_decrypt: ("kvguard-decrypt",), t_decrypt_modes: ("kvguard-decrypt",), t_webfirewall: ("kvguard-webfirewall",)}.get(t, ()) if not os.path.exists(f"{bins}/{b}")]
        if t is t_published and not os.path.exists(args.pebble):
            missing = [args.pebble]
        elif t is t_published and not os.path.exists(f"{bins}/kvguard-dnsproof"):
            missing = ["kvguard-dnsproof"]
        why = "there is no " + " and no ".join(missing) if missing else lacks and f"this kernel has no {lacks}"
        if why:
            skip(t.__doc__, why)
        else:
            test(t)
    more = [t for t in routing.tests if not only or t.__name__[2:] in only]
    if subprocess.run(["unshare", "-n", "ip", "link", "add", "x", "type", "vrf", "table", "7"], capture_output=True).returncode:
        for t in more:
            skip(t.__doc__, "this kernel has no VRFs")
    elif more:
        try:
            routing.start()
            for t in more:
                test(t)
        finally:
            routing.stop()
    more = [t for t in sdwan.tests if not only or t.__name__[2:] in only]
    if subprocess.run(["unshare", "-n", "ip", "link", "add", "x", "type", "wireguard"], capture_output=True).returncode:
        for t in more:
            skip(t.__doc__, "this kernel has no WireGuard")
    elif more:
        try:
            sdwan.start()
            for t in more:
                test(t)
        finally:
            sdwan.stop()
finally:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    time.sleep(0.5)
    if failed:
        for n in ("kvguardd", "kvguardd-branch", "kvguardd-m1", "failover-m1", "kvguardd-m2", "failover-m2", "apps-m1", "apps-m2", "kvguardd-hub", "bastion", "sshd", "sshd-copies", "pebble", "haproxy", "charon-fw", "charon-road", "tailscaled-fw", "tailscaled-road", "testcontrol", "cloudflared", "pangolin", "pangolin-server", "ngrok", "ngrok-server", "zerotier-road", "zerotier-fw", "headscale", "pppd", "pppoe-server", "networkd", "pd-server", "unbound", "own-dns", "dot", "tayga", "tayga-fw", "tayga-wan", "dns64", "four-dns", "igmpproxy", "dnsmasq", "filter", "nexora-mgmt", "nexora-engine", "suricata-block", "suricata-detect", "kvguard-apps", "decrypt", "webfirewall", "echo", "kvguardd-west", "kvguardd-hq", "networkd-west", "nfcapd", "snmpd", "syslog", "iperf-client", "iperf-server", "fakemodem", "ups-driver", "upsd", "ups-card", "dbus", "accelerate-west", "accelerate-hq", "kvguardd-far", "accelerate-far", "accelerate-m1", "accelerate-m2", "radius", "dnszone", "wifi-fw", "wifi-wifi0", "wifi-up0", "wifi-follow", "wifi-other", "wifi-air1", "wifi-air2"):
            if os.path.exists(f"{tmp}/{n}.log"):
                print(f"---- {n}\n" + "".join(open(f"{tmp}/{n}.log", errors="replace").readlines()[-25:]))
    for n in NS:
        subprocess.run(["ip", "netns", "del", n], capture_output=True)
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.rmtree("/etc/netns/wan", ignore_errors=True)
    shutil.rmtree("/etc/netns/fw", ignore_errors=True)
print(f"{len(passed)} passed, {len(failed)} failed, {len(skipped)} skipped")
sys.exit(1 if failed else 0)
