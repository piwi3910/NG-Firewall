"""Tests of routing protocols, VRFs, policy routes and tunnels, for run.py.

systemd-networkd and FRRouting run with the files that kvguardd writes. The
firewall gets three more networks:
  peer   a router that speaks all routing protocols, on core0
  line2  a second internet line, on wan1
  far    the far end of the tunnels, which only they lead to
  reda, redb   two hosts in the VRF red, with addresses used elsewhere too
  desk   a host on a network that EVPN stretches to other sites
"""
import copy, ctypes, glob, os, subprocess, time
import __main__ as main
from __main__ import api, bins, commit, edit, has_flowtable, listen, offloaded, pings, plain, reaches, seen_as, sh, spawn, tmp, wait  # noqa: F401

NS = ["peer", "line2", "far", "reda", "redb", "desk"]
state = {"networkd": None, "frr": None, "files": {}}
FRR = "/usr/lib/frr/"


def link(name, ns, addrs, peer_addrs, routes=()):
    sh(f"ip link add {name} netns fw type veth peer name eth0 netns {ns}")
    sh("ip link set eth0 up", ns)
    sh(f"ip link set {name} up", "fw")
    for a in peer_addrs:
        sh(f"ip addr add {a} dev eth0", ns)
    for r in routes:
        sh(f"ip route add {r}", ns)
    return {"name": name, "type": "ethernet", "mode": "static", "addresses": addrs}


def zone(c, name, *interfaces, **more):
    c["zones"].append({"name": name, "interfaces": list(interfaces), **more})


def allow(c, a, b, **more):
    c["policies"].append({"name": f"{a}-{b}", "from": a, "to": b, "action": "allow", **more})


def frr(ns, *config):
    """Starts FRRouting next to the firewall."""
    os.makedirs(f"/etc/frr/{ns}", exist_ok=True)
    daemons = open(f"{tmp}/root/etc/frr/daemons").read() if ns == "fw" else "\n".join(f"{d}=yes" for d in ("bgpd", "ospfd", "ospf6d", "ripd", "isisd", "bfdd")) + "\nvtysh_enable=yes\n"
    open(f"/etc/frr/{ns}/daemons", "w").write(daemons)
    open(f"/etc/frr/{ns}/frr.conf", "w").write("\n".join(config) + "\n")
    sh(f"chown -R frr:frr /etc/frr/{ns}", check=False)
    # Its programs keep what they are given to write to, so not a pipe.
    try:
        sh(f"{FRR}frrinit.sh start {ns} > {tmp}/frr-{ns}.log 2>&1 < /dev/null", ns, timeout=60)
    except Exception as e:
        raise RuntimeError(f"FRRouting does not start: {e} {open(f'{tmp}/frr-{ns}.log').read()[-1500:]}")


def answers():
    """Lets kvguardd ask the FRRouting of this test, which it finds where the one of a real firewall is."""
    for d in ("zebra", "bgpd"):
        if not os.path.exists(f"/run/frr/{d}.vty"):
            os.symlink(f"fw/{d}.vty", f"/run/frr/{d}.vty")
    # Started again, because the directory is only in the mounts of this test.
    main.fwd.terminate(); main.fwd.wait()
    main.fwd = main.start(main.fast)
    wait(main.ready, "the restart", 60)


def reload(ns):
    """Loads a changed configuration without a restart, as the service does."""
    r = sh(f"{FRR}frr-reload.py --reload --pathspace {ns} --bindir /usr/bin --confdir /etc/frr/{ns} --rundir /var/run/frr/{ns} /etc/frr/{ns}/frr.conf", ns, check=False, timeout=90)
    said = [x for x in (r.stdout + r.stderr).splitlines() if not x.endswith(("sending configuration", "done", "No such file or directory'.", "failure: 11"))]
    if r.returncode:
        for f in glob.glob("/var/log/frr/frr-reload*.log"):
            said += [x for x in open(f, errors="replace").read().splitlines()[-400:] if "ERROR" in x or "WARNING" in x]
        raise RuntimeError("\n".join(said)[-4000:])


def sync():
    """Puts the files of kvguardd in force, which the service does on a real firewall."""
    d = f"{tmp}/root/etc/systemd/network/"
    now = {os.path.basename(f): open(f).read() for f in glob.glob(d + "10-kvguard-*")}
    old = state["files"]
    if now != old:
        if state["networkd"]:
            state["networkd"].terminate(); state["networkd"].wait()
        for f in set(old) | set(now):
            if old.get(f) != now.get(f):
                if f.endswith(".netdev") and f in old:
                    if "Kind=l2tp" in old[f]:
                        sh("ip l2tp del tunnel tunnel_id 5", "fw", check=False)
                    sh(f"ip link del {f.removeprefix('10-kvguard-').removesuffix('.netdev')}", "fw", check=False)
        for f in glob.glob("/etc/systemd/network/*"):
            os.remove(f)
        for f, text in now.items():
            open("/etc/systemd/network/" + f, "w").write(text)
        state["files"] = now
        state["networkd"] = spawn(["/lib/systemd/systemd-networkd"], "fw", "networkd")
        time.sleep(2)
    conf = f"{tmp}/root/etc/frr/frr.conf"
    text = open(conf).read()
    if state["frr"] is not None and text != state["frr"]:
        open("/etc/frr/fw/frr.conf", "w").write(text)
        reload("fw")
        state["frr"] = text


def apply(change):
    commit(change)
    sync()


def remove(c, *names):
    for part in ("policies", "zones", "interfaces", "addresses", "standards"):
        c[part] = [x for x in c.get(part) or [] if x["name"] not in names]


def start():
    ctypes.CDLL(None).unshare(0x20000)  # own mounts, so nothing here reaches the machine
    sh("mount --make-rprivate /")
    for d in ("/etc/systemd/network", "/etc/frr", "/run/frr", "/run/systemd", "/run/udev"):
        os.makedirs(d, exist_ok=True)
        sh(f"mount -t tmpfs -o mode=755 tmpfs {d}")
    sh("chown frr:frr /run/frr /etc/frr")
    # networkd waits until udev has seen an interface, and there is none here.
    os.makedirs("/run/udev/data")
    for i in range(1, 300):
        open(f"/run/udev/data/n{i}", "w").write("I:1\n")
    for m in ("vrf", "ip_gre", "ip6_gre", "ipip", "ip6_tunnel", "sit", "vxlan", "geneve", "l2tp_eth", "l2tp_ip", "l2tp_ip6", "nft_fib_inet"):
        sh(f"modprobe {m}", check=False)
    for n in NS:
        sh(f"ip netns del {n}", check=False)
        sh(f"ip netns add {n}")
        sh("ip link set lo up", n)
        sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_dad=0", n)
    for line in open(os.path.dirname(os.path.abspath(__file__)) + "/../../packaging/files/sysctl.conf"):
        if "=" in line and not line.startswith("#") and "conntrack_max" not in line and "netdev_max" not in line:
            sh("sysctl -qw " + line.replace(" ", ""), "fw", check=False)
    # The PPPoE test leaves its connection and a route behind.
    sh("ip route del 198.51.100.0/24 dev dsl", "fw", check=False)
    sh("ip link del isp0", "fw", check=False)
    networks = [
        link("core0", "peer", ["10.0.12.1/24", "2001:db8:12::1/64"], ["10.0.12.2/24", "2001:db8:12::2/64"], ["192.168.1.0/24 via 10.0.12.1"]),
        link("wan1", "line2", ["198.18.0.2/24"], ["198.18.0.1/24", "198.51.100.7/32", "198.51.100.8/32"], ["192.168.0.0/16 via 198.18.0.2"]),
        link("red0", "reda", ["192.168.1.1/24"], ["192.168.1.10/24"], ["default via 192.168.1.1"]),
        link("red1", "redb", ["10.77.0.1/24"], ["10.77.0.10/24"], ["default via 10.77.0.1"]),
    ]
    # IS-IS announces all networks of its interfaces, so it has one of its own.
    sh("ip link add isis type veth peer name isis1", "peer"); sh("ip link set isis up", "peer"); sh("ip link set isis1 up", "peer")
    for i, p in enumerate(("bgp", "ospf", "isis", "rip")):
        sh(f"ip addr add 10.9{i + 1}.0.1/16 dev {'isis' if p == 'isis' else 'lo'}", "peer")
    sh("ip addr add 10.66.0.1/16 dev lo", "peer")
    sh("ip addr add 2001:db8:92::1/64 dev lo", "peer")
    for ns in NS:
        listen(ns, 80, f"listen-{ns}")
    def f(c):
        # Nothing that other tests left behind.
        c.clear(); c.update(copy.deepcopy(plain))
        c["interfaces"] += networks
        zone(c, "core", "core0"); zone(c, "second", "wan1")
        zone(c, "reda", "red0", access=["ping", "https"]); zone(c, "redb", "red1")
        c["vrfs"] = [{"name": "red", "interfaces": ["red0", "red1"]}]
        allow(c, "inside", "core"); allow(c, "inside", "second"); allow(c, "reda", "redb")
        c["standards"].append({"name": "second", "to": "second", "sender": {"use": "outgoing"}})
    apply(f)


def t_vrf():
    "interfaces in a VRF reach each other and nothing else, with addresses used elsewhere too"
    wait(lambda: pings("reda", "192.168.1.1"), "the VRF", 40)
    assert seen_as("reda", "10.77.0.10", 80) == "192.168.1.10"
    assert not reaches("redb", "192.168.1.10"), "no policy allows this"
    assert reaches("reda", "192.168.1.1", 4443), "the firewall itself"
    assert not pings("redb", "10.77.0.1"), "this zone has no access"
    assert not reaches("reda", "203.0.113.1") and not reaches("lan", "10.77.0.10")
    assert seen_as("lan", "203.0.113.1", 80) == "203.0.113.2", "the main table lost the same address"
    to = lambda a, table: api("GET", f"/status/routes/lookup?address={a}&table={table}")
    assert to("10.77.0.10", "red")["route"]["table"] == "red" and to("10.77.0.1", "red")["result"] == "local"
    # Linux asks the main table when a VRF has no route, and the answer has to say so.
    assert to("203.0.113.1", "red")["route"]["table"] == "main" and to("203.0.113.1", "main")["route"]["table"] == "main"
    tables = {t["value"]: t["count"] for t in api("GET", "/status/routes?limit=1")["tables"]}
    assert tables["red"] >= 2 and tables["main"] >= 2, tables


def t_protocols():
    "BGP, OSPF, IS-IS and RIP bring routes, and traffic follows them"
    frr("peer",
        "ip prefix-list bgp permit 10.91.0.0/16", "ip prefix-list bgp permit 10.66.0.0/16", "ip prefix-list ospf permit 10.92.0.0/16",
        "ip prefix-list isis permit 10.93.0.0/16", "ip prefix-list rip permit 10.94.0.0/16",
        *[f"route-map {p} permit 1\n match ip address prefix-list {p}\nexit" for p in ("bgp", "ospf", "isis", "rip")],
        "interface eth0", " ip ospf hello-interval 1", " ip ospf dead-interval 4", " ip ospf authentication message-digest", " ip ospf message-digest-key 1 md5 ospfpw", " ip ospf area 0",
        " ip router isis x", " isis password md5 isispw", " isis hello-interval 1", " ip rip authentication mode md5", " ip rip authentication string rippw", "exit",
        "interface isis", " ip router isis x", " isis passive", "exit",
        "router bgp 65002", " bgp router-id 10.0.0.2", " no bgp ebgp-requires-policy", " neighbor 10.0.12.1 remote-as 65001", " neighbor 10.0.12.1 password bgppw", " neighbor 10.0.12.1 bfd", " neighbor 10.0.12.1 timers 3 9", " neighbor 10.0.12.1 timers connect 2",
        " address-family ipv4 unicast", "  redistribute connected route-map bgp", " exit-address-family", "exit",
        "router ospf", " ospf router-id 10.0.0.2", " redistribute connected route-map ospf", "exit",
        "router isis x", " net 49.0001.0000.0000.0002.00", " is-type level-2-only", " metric-style wide", "exit",
        "router rip", " version 2", " timers basic 5 30 20", " network eth0", " redistribute connected route-map rip", "exit")
    def f(c):
        c["addresses"].append({"name": "partner", "type": "dynamic"})
        c["routing"] = {
            "routerId": "10.0.0.1", "bfd": {"intervalMs": 500},  # slower than usual, for busy test machines
            "bgp": {"as": 65001, "networks": ["192.168.1.0/24"], "neighbors": [{"address": "10.0.12.2", "as": 65002, "password": "bgppw", "bfd": True, "holdSeconds": 9, "accept": ["partner"]}]},
            "ospf": {"interfaces": [{"interface": "core0", "password": "ospfpw", "helloSeconds": 1}]},
            "isis": {"area": "49.0001", "interfaces": [{"interface": "core0", "password": "isispw"}]},
            "rip": {"interfaces": [{"interface": "core0", "password": "rippw"}]}}
    api("POST", "/config/commit", {"revision": edit(f)["revision"]})
    api("PUT", "/objects/partner/entries", {"entries": ["10.91.0.0/16"]})
    # A changed object reaches the file a moment later.
    conf = lambda: open(f"{tmp}/root/etc/frr/frr.conf").read()
    wait(lambda: "10.91.0.0/16" in conf(), "the object in the settings of FRRouting")
    sync()
    state["frr"] = conf()
    frr("fw", state["frr"])
    # Starting everything at once is slow without hardware virtualisation, and
    # a program that starts late misses its settings. The real service checks.
    time.sleep(3)
    reload("fw"); reload("peer")
    routes = lambda p: {r["destination"] for r in api("GET", f"/status/routes?protocol={p}")["routes"]}
    for p, net in (("bgp", "10.91.0.0/16"), ("ospf", "10.92.0.0/16"), ("isis", "10.93.0.0/16"), ("rip", "10.94.0.0/16")):
        try:
            wait(lambda: net in routes(p), f"the route from {p}", 60)
        except RuntimeError as e:
            show = lambda ns, what: sh(f"vtysh -N {ns} -c 'show {what}'", ns, check=False).stdout
            raise RuntimeError(f"{e}\n" + "".join(show(ns, w) for ns in ("fw", "peer") for w in ("bgp summary", "bfd peers brief", "ip ospf neighbor", "isis neighbor", "ip rip status", "ip route")) + sh("ip route", "fw").stdout)
        assert reaches("lan", net.replace("0.0/16", "0.1")), f"traffic over {p}"
    assert "10.66.0.0/16" not in routes("bgp"), "a network outside the object was accepted"
    api("POST", "/objects/partner/entries", {"add": ["10.66.0.0/16"]})
    wait(lambda: "10.66.0.0/16" in conf(), "the added network in the settings of FRRouting")
    sync()
    wait(lambda: "10.66.0.0/16" in routes("bgp"), "the network added to the object", 30)
    answers()
    best = api("GET", "/status/routes?table=main&search=destination:10.91.0.0/16")["routes"][0]
    assert best["used"] and best["distance"] == 20 and best["ageSeconds"] >= 0, best
    # The own network is better than what OSPF tells about it, which waits.
    waiting = api("GET", "/status/routes?search=state:candidate+protocol:ospf")["routes"]
    assert "10.0.12.0/24" in {r["destination"] for r in waiting}, waiting
    found = api("GET", "/status/routes/lookup?address=10.92.3.4")
    assert found["result"] == "route" and found["route"]["protocol"] == "ospf" and found["route"]["destination"] == "10.92.0.0/16", found


def t_neighbors():
    "the state of neighbors is known, and a dead one is noticed at once"
    up = lambda what: sh(f"vtysh -N fw -c 'show {what}'", "fw").stdout
    assert '"bgpState":"Established"' in up("bgp vrf all neighbors json").replace(" ", "")
    wait(lambda: '"status":"up"' in up("bfd peers json").replace(" ", ""), "BFD", 30)
    sh("ip link set eth0 down", "peer")
    try:
        wait(lambda: '"bgpState":"Established"' not in up("bgp vrf all neighbors json").replace(" ", ""), "the end of the session", 5)
        wait(lambda: not api("GET", "/status/routes?protocol=bgp")["routes"], "the routes to go", 5)
    finally:
        sh("ip link set eth0 up", "peer")


def t_route_tags():
    "tags on routes come in and leave with OSPF and BGP, and an object holds the routes with a tag"
    answers()
    told = open("/etc/frr/peer/frr.conf").read()
    more = told.replace("route-map bgp permit 1\n match ip address prefix-list bgp\n", "route-map bgp permit 1\n match ip address prefix-list bgp\n set community 65001:7\n") \
               .replace("route-map ospf permit 1\n match ip address prefix-list ospf\n", "route-map ospf permit 1\n match ip address prefix-list ospf\n set tag 900\n")
    assert more.count("set ") == told.count("set ") + 2
    open("/etc/frr/peer/frr.conf", "w").write(more)
    reload("peer")
    before = copy.deepcopy(api("GET", "/config/running"))
    def f(c):
        c["tags"] = [{"name": "partner", "number": 7, "community": "65001:7"}, {"name": "branch", "number": 9, "routeNumber": 900}]
        c["addresses"] += [{"name": "partners", "type": "tag", "tags": ["partner"]}, {"name": "branches", "type": "tag", "tags": ["branch"]}]
        c["routes"] += [{"destination": "10.51.0.0/16", "gateway": "192.168.1.10", "tag": "partner"}, {"destination": "10.52.0.0/16", "gateway": "192.168.1.10"}]
        c["routing"]["bgp"].update(redistribute=["static"], redistributeTags=["partner"])
        c["routing"]["ospf"].update(redistribute=["static"])
        c["policies"].insert(0, {"name": "no-branches", "from": "inside", "to": "core", "destinations": ["branches"], "action": "reject"})
    apply(f)
    has = lambda name: {e for o in api("GET", "/objects") if o["name"] == name for e in o["entries"]}
    try:
        wait(lambda: {"10.51.0.0/16", "10.91.0.0/16"} <= has("partners"), "the routes with the community", 40)
    except RuntimeError as e:
        show = lambda ns, what: f"--- {ns} {what}\n" + sh(f"vtysh -N {ns} -c 'show {what}'", ns, check=False).stdout[-2500:]
        raise RuntimeError(f"{e}: {[o for o in api('GET', '/objects') if o['type'] == 'tag']}\n" + "".join(show("fw", w) for w in ("ip route tag 7", "ip bgp 10.0.12.0/24", "ip bgp 10.91.0.0/16", "route-map accept-10.0.12.2", "ip prefix-list")) + "".join(show("peer", w) for w in ("running-config",)))
    wait(lambda: "10.92.0.0/16" in has("branches"), "the route with the number of OSPF", 40)
    wait(lambda: not reaches("lan", "10.92.0.1"), "the policy on the object")
    assert reaches("lan", "10.91.0.1"), "a route with another tag"
    at_peer = lambda what: sh(f"vtysh -N peer -c 'show {what}'", "peer", check=False).stdout
    wait(lambda: "65001:7" in at_peer("ip bgp 10.51.0.0/16"), "the community at the neighbor", 40)
    assert "10.52.0.0/16" not in at_peer("ip bgp"), "a route without the tag was announced"
    wait(lambda: "Route Tag: 7" in at_peer("ip ospf database external 10.51.0.0") or "Tag: 7" in at_peer("ip ospf database external 10.51.0.0"), "the number in OSPF", 40)
    open("/etc/frr/peer/frr.conf", "w").write(told)
    reload("peer")
    def back(c): c.clear(); c.update(before)
    apply(back)


def t_policy_routes():
    "chosen traffic takes the second line, answers go back where they came from, and strict drops when it is down"
    def f(c):
        c["addresses"] += [{"name": "movers", "type": "dynamic"}, {"name": "exempt", "type": "static", "values": ["198.51.100.8"]}]
        c["services"].append({"name": "port-8080", "protocol": "tcp", "ports": ["8080"]})
        c["policies"][:0] = [{"name": "exception", "from": "inside", "destinations": ["exempt"], "action": "continue", "wayOut": {"normal": True}},
                             {"name": "over-second", "from": "inside", "sources": ["movers"], "action": "continue", "wayOut": {"gateway": "198.18.0.1", "strict": True}},
                             {"name": "web2", "from": "second", "services": ["port-8080"], "action": "continue", "sendTo": {"address": "192.168.1.10", "port": "80"}}]
        allow(c, "second", "inside", services=["web"])
    apply(f)
    line = lambda to="198.51.100.7": seen_as("lan", to, 80)
    try:
        wait(lambda: line() == "203.0.113.2", "the normal way", 20)
    except RuntimeError as e:
        raise RuntimeError(f"{e}, got {line()!r}\n" + "\n".join(sh(x, "fw", check=False).stdout for x in (
            "ip rule", "ip route show table all", "ip -br address", "ip route get 198.51.100.7 from 192.168.1.10 iif lan0")))
    # A connection that came in over the second line is answered there, though
    # the default route is the first.
    sh("ip addr add 192.0.2.50/32 dev lo", "line2")
    sh("ip route add 192.168.1.0/24 via 198.18.0.2 src 192.0.2.50", "line2", check=False)
    assert sh("nc -s 192.0.2.50 -w 2 198.18.0.2 8080", "line2", check=False).stdout.endswith("192.0.2.50"), "the answer took the wrong line"
    api("PUT", "/objects/movers/entries", {"entries": ["192.168.1.10"]})
    assert line() == "198.18.0.2", "the policy route has no effect"
    assert line("198.51.100.8") == "203.0.113.2", "the exception has no effect"
    assert reaches("lan", "10.0.12.2"), "other inside networks must stay reachable"
    if has_flowtable():
        offloaded("lan", "198.51.100.7", server="line2")

    # The decrypting proxy makes its own connection, which goes the same way.
    # The engine is not running, and traffic passes then.
    for ns in ("wan", "line2"):
        listen(ns, 8443, f"secure-{ns}")
    def decrypted(on):
        def f(c):
            c["ips"] = c["decryption"] = {"enabled": True} if on else None
            for p in c["policies"]:
                if p["from"] == "inside" and p["to"] in ("outside", "second"):
                    p.update(ips="detect" if on else None, tls="open" if on else None)
        apply(f)
    os.makedirs(f"{tmp}/root/run/kvguard-decrypt", exist_ok=True)
    decrypted(True)
    proxy = spawn([f"{bins}/kvguard-decrypt", "-config", f"{tmp}/root/etc/kvguard/generated/decrypt.json",
                   "-authority", f"{tmp}/state/decryption/authority.pem", "-socket", f"{tmp}/root/run/kvguard-decrypt/control.sock"], "fw", "decrypt")
    try:
        wait(lambda: api("GET", "/status/decryption")["running"], "the proxy", 30)
        through = lambda to: sh(f"nc -w 6 {to} 8443", "lan", check=False).stdout.replace("::ffff:", "").strip()
        assert through("198.51.100.7") == "198.18.0.2", "the proxy ignores the policy route"
        assert through("198.51.100.8") == "203.0.113.2", "the proxy ignores the exception"
        assert api("GET", "/status/decryption")["passed"] == 2, "not through the proxy"
        sh("ip link set eth0 down", "line2")
        time.sleep(1)
        assert through("198.51.100.7") == "", "the proxy sent strict traffic another way"
    finally:
        sh("ip link set eth0 up", "line2")
        proxy.terminate(); proxy.wait()
        decrypted(False)
    wait(lambda: line() == "198.18.0.2", "the second line again", 20)
    # The same while the app is looked for, which uses other bits of the marks.
    apply(lambda c: c["system"].update(identifyApps=True))
    p = spawn([f"{bins}/kvguard-apps", "-apps", f"{tmp}/root/etc/kvguard/generated/apps.json"], "fw", "kvguard-apps")
    wait(lambda: len(sh("cat /proc/net/netfilter/nfnetlink_queue", "fw", check=False).stdout.splitlines()) == 3, "the classifier")
    try:
        assert line() == "198.18.0.2" and line("198.51.100.8") == "203.0.113.2", "looking for the app changes the way"
        assert sh("nc -s 192.0.2.50 -w 2 198.18.0.2 8080", "line2", check=False).stdout.endswith("192.0.2.50"), "looking for the app changes the way of answers"
        if has_flowtable():
            offloaded("lan", "198.51.100.7", server="line2")
    finally:
        apply(lambda c: c["system"].pop("identifyApps"))
        p.terminate()
    sh("ip link set eth0 down", "line2")
    try:
        time.sleep(1)
        assert line() == "", "strict traffic left another way"
        def loose(c): next(p for p in c["policies"] if p["name"] == "over-second")["wayOut"]["strict"] = False
        apply(loose)
        wait(lambda: line() == "203.0.113.2", "the way back to the routing table", 20)
    finally:
        sh("ip link set eth0 up", "line2")
    api("PUT", "/objects/movers/entries", {"entries": []})


def t_traffic_tags():
    "a tag set by a rule or a policy decides the way out, NAT and what the policies allow"
    before = copy.deepcopy(api("GET", "/config/running"))
    def f(c):
        c["tags"] = [{"name": "voice", "number": 7, "dscp": "af41"}, {"name": "bulk", "number": 4095}]
        c["tagging"] = [{"name": "calls", "from": "inside", "dscp": ["ef"], "tag": "voice"}]
        c["policies"] = [p for p in c["policies"] if p["name"] not in ("exception", "over-second", "web2")]
        for p in c["policies"]:
            if p["from"] == "inside" and p["to"] == "outside":
                p["setTag"] = "bulk"
        c["policies"].insert(0, {"name": "calls-only", "from": "inside", "to": "second", "tags": ["bulk"], "action": "reject"})
        c["policies"][:0] = [{"name": "calls", "from": "inside", "tags": ["voice"], "action": "continue", "wayOut": {"gateway": "198.18.0.1"}},
                             {"name": "bulk", "to": "outside", "tags": ["bulk"], "action": "continue", "sender": {"use": "address", "address": "203.0.113.77"}}]
        # In the configuration, because networkd takes away what somebody else added.
        next(i for i in c["interfaces"] if i["name"] == "wan0")["addresses"].append("203.0.113.77/32")
    apply(f)
    line = lambda more="", to="198.51.100.7": sh(f"nc {more} -w 2 {to} 80", "lan", check=False).stdout.replace("::ffff:", "").strip()
    try:
        try:
            wait(lambda: line() == "203.0.113.77", "the address of the tag that the policy sets", 20)
        except RuntimeError:
            raise RuntimeError(f"the policy sets no tag: {line()!r} from line 1, " + sh("nft list ruleset | grep -E 'bulk|calls|snat|mark set|masquerade'; ip -br addr; ip rule", "fw", check=False).stdout)
        dump = spawn(["timeout", "8", "tcpdump", "-vlnni", "eth0", "tcp dst port 80"], "line2", "priority")
        time.sleep(1)
        wait(lambda: line("-T 0xb8") == "198.18.0.2", "the way out of the tag that the rule sets", 20)
        dump.wait()
        seen = open(f"{tmp}/priority.log").read()
        assert "tos 0x88" in seen and "tos 0xb8" not in seen, f"the priority of the tag: {seen[-1500:]}"
        listed = lambda t: [x["source"] for x in api("GET", f"/status/connections?tag={t}")["connections"]]
        assert "192.168.1.10" in listed("voice") and "192.168.1.10" in listed("bulk"), sh("conntrack -L", "fw").stdout
        ask = lambda **kw: api("POST", "/tools/policy-test", {"source": "192.168.1.10", "destination": "198.51.100.7", "protocol": "tcp", "port": 80, **kw})
        a, b = ask(), ask(dscp="ef")
        assert (a["to"], a["tag"]) == ("outside", "bulk") and any("203.0.113.77" in s for s in a["steps"]), a
        assert (b["to"], b["tag"]) == ("second", "voice"), b
        r = api("POST", "/tools/policy-test", {"source": "192.168.1.10", "destination": "10.77.0.10", "protocol": "tcp", "port": 80, "interface": "red0"})
        assert (r["action"], r["to"]) == ("allow", "redb"), r
    finally:
        def back(c): c.clear(); c.update(before)
        apply(back)


def t_tunnels():
    "GRE, IPIP, VXLAN, Geneve and L2TP tunnels carry traffic, only from their far end and only as policies allow"
    kinds = {
        "gre": ({"id": 7}, "type gre remote 203.0.113.2 local 203.0.113.1 key 7 ttl 64"),
        "ipip": ({}, "type ipip remote 203.0.113.2 local 203.0.113.1 ttl 64"),
        "vxlan": ({"id": 100}, "type vxlan id 100 remote 203.0.113.2 local 203.0.113.1 dstport 4789"),
        "geneve": ({"id": 101}, "type geneve id 101 remote 203.0.113.2 dstport 6081"),
        "l2tp": ({"id": 5, "local": "203.0.113.2"}, None),
    }
    def f(c):
        for i, (k, (t, _)) in enumerate(kinds.items()):
            c["interfaces"].append({"name": f"t-{k}", "type": k, "mode": "static", "addresses": [f"10.200.{i}.1/24"], "tunnel": {"remote": "203.0.113.1", **t}})
            c["routes"].append({"destination": f"10.210.{i}.0/24", "gateway": f"10.200.{i}.2"})
        c["interfaces"].append({"name": "t-sit", "type": "sit", "mode": "static", "addresses": ["2001:db8:60::1/64"], "tunnel": {"remote": "203.0.113.1", "local": "203.0.113.2"}})
        c["interfaces"].append({"name": "t-gre6", "type": "gre", "mode": "static", "addresses": ["10.200.9.1/24"], "tunnel": {"remote": "2001:db8:1::1", "local": "2001:db8:1::2"}})
        zone(c, "sites", *[f"t-{k}" for k in kinds], "t-gre6", "t-sit")
        allow(c, "inside", "sites")
    apply(f)
    def far(name, *addrs):
        # Moved away, so nothing but the tunnel leads to these addresses.
        sh(f"ip link set {name} netns far", "wan")
        sh(f"ip link set {name} up", "far")
        for a in addrs:
            sh(f"ip addr add {a} dev {name}", "far")
    for i, (k, (_, how)) in enumerate(kinds.items()):
        if how:
            sh(f"ip link add far-{k} {how}", "wan")
        else:
            sh("ip l2tp add tunnel tunnel_id 5 peer_tunnel_id 5 encap ip local 203.0.113.1 remote 203.0.113.2", "wan")
            sh(f"ip l2tp add session name far-{k} tunnel_id 5 session_id 5 peer_session_id 5", "wan")
        far(f"far-{k}", f"10.200.{i}.2/24", f"10.210.{i}.1/24")
    sh("ip link add far-gre6 type ip6gre remote 2001:db8:1::2 local 2001:db8:1::1", "wan")
    far("far-gre6", "10.200.9.2/24")
    sh("ip link add far-sit type sit remote 203.0.113.2 local 203.0.113.1 ttl 64", "wan")
    far("far-sit", "2001:db8:60::2/64")
    sh("ip -6 route replace 2001:db8:2::/64 via 2001:db8:60::1", "far")
    bad = []
    for i, k in enumerate(kinds):
        try:
            sh(f"ip route replace 192.168.1.0/24 via 10.200.{i}.1", "far")
            wait(lambda: pings("lan", f"10.200.{i}.2"), k, 10)
            assert reaches("lan", f"10.210.{i}.1"), "no traffic to the network behind it"
            assert not reaches("far", "192.168.1.10") and not pings("far", f"10.200.{i}.1"), "it lets traffic in"
            # Large packets must fit too.
            assert sh(f"sh -c 'head -c 300000 /dev/zero | nc -N -w 3 10.210.{i}.1 80'", "lan", check=False).returncode == 0, "large packets do not fit"
        except Exception as e:
            bad.append(f"{k}: {e}")
    sh("ip route replace 192.168.1.0/24 via 10.200.9.1", "far")
    if not pings("lan", "10.200.9.2"):
        bad.append("GRE over IPv6")
    if not pings("lan", "2001:db8:60::2") or pings("far", "2001:db8:2::10"):
        bad.append("6in4")
    assert not bad, bad
    # Without the tunnels nothing of them is left, and they come back.
    def gone(c):
        state["kept"] = [i for i in c["interfaces"] if i["name"].startswith("t-")]
        remove(c, *[i["name"] for i in state["kept"]], "sites", "inside-sites")
        c["routes"] = [r for r in c["routes"] if not r["destination"].startswith("10.210.")]
    apply(gone)
    assert "t-" not in sh("ip -br link", "fw").stdout and not reaches("wan", "203.0.113.2", 4443)


def site(ns, local, n, asn):
    """Another site: the stretched network 100 and the VRF red, as a router of any brand would have them."""
    for vni, br in ((100, "stretch"), (4000, "red-sites")):
        sh(f"ip link add {br} type bridge", ns)
        sh(f"ip link add vx{vni} type vxlan id {vni} local {local} dstport 4789 nolearning", ns)
        sh(f"ip link set vx{vni} master {br} addrgenmode none", ns)
        sh(f"bridge link set dev vx{vni} learning off neigh_suppress on", ns)
    sh("ip link add red type vrf table 100", ns); sh("ip link set red-sites master red addrgenmode none", ns)
    sh("ip link add shop type dummy", ns); sh("ip link set shop master red", ns)
    for d in ("red", "stretch", "vx100", "red-sites", "vx4000", "shop"):
        sh(f"ip link set {d} up", ns)
    sh(f"ip addr add 10.50.0.{n}/24 dev stretch", ns)
    sh(f"ip addr add 10.6{n}.0.1/24 dev shop", ns); sh(f"ip addr add 2001:db8:6{n}::1/64 dev shop", ns)
    sh("ip route replace 192.168.1.0/24 via 10.50.0.1", ns)  # answers, and lets this site try
    config = ("vrf red", " vni 4000", "exit-vrf",
              f"router bgp {asn}", f" bgp router-id 10.0.0.{n}", " no bgp ebgp-requires-policy", " no bgp default ipv4-unicast", " neighbor 10.0.12.1 remote-as 65001", " neighbor 10.0.12.1 timers connect 2",
              " address-family l2vpn evpn", "  neighbor 10.0.12.1 activate", "  advertise-all-vni", "  advertise-svi-ip", " exit-address-family", "exit",
              f"router bgp {asn} vrf red", f" bgp router-id 10.0.0.{n}", " address-family ipv4 unicast", "  redistribute connected", " exit-address-family", " address-family ipv6 unicast", "  redistribute connected", " exit-address-family",
              " address-family l2vpn evpn", "  advertise ipv4 unicast", "  advertise ipv6 unicast", " exit-address-family", "exit")
    if os.path.exists(f"/etc/frr/{ns}/daemons"):
        # It starts afresh: a reload reports an error when IS-IS with a hello interval leaves an interface.
        sh(f"{FRR}frrinit.sh stop {ns} > /dev/null 2>&1 < /dev/null", ns, timeout=60)
    frr(ns, *config)
    time.sleep(3)
    reload(ns)


def forged(ns, mac):
    """Whether a tunnel packet from ns reaches the desk. It poses as a device on the stretched network."""
    dump = subprocess.Popen(["ip", "netns", "exec", "desk", "timeout", "6", "tcpdump", "-lnnei", "eth0", "ether", "src", mac], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(2)
    frame = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) + b"\x88\xb5" + bytes(50)
    packet = b"\x08\0\0\0" + (100 << 8).to_bytes(4, "big") + frame
    sh(f"python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(bytes.fromhex(\"{packet.hex()}\"), (\"10.0.12.1\", 4789)) for _ in range(3)]'", ns)
    return mac in dump.communicate()[0]


def t_evpn():
    "EVPN stretches a network to two other sites and routes between the parts of a VRF, only from known far ends and as policies allow"
    sh("ip link add desk0 netns fw type veth peer name eth0 netns desk")
    sh("ip link set eth0 up", "desk"); sh("ip addr add 10.50.0.10/24 dev eth0", "desk"); sh("ip route add default via 10.50.0.1", "desk")
    sh("ip addr add 2001:db8:77::10/64 dev eth0", "reda"); sh("ip route add default via 2001:db8:77::1", "reda")
    sh("ip route replace 10.0.12.0/24 via 198.18.0.2", "line2"); sh("ip route replace 10.0.12.0/24 via 203.0.113.2", "wan")
    def f(c):
        c["addresses"].append({"name": "sites", "type": "static", "values": ["10.0.12.2", "198.18.0.1"]})
        for i in c["interfaces"]:
            if i["name"] == "red0":
                i["addresses"].append("2001:db8:77::1/64")
        evpn = {"evpn": True, "local": "10.0.12.1", "farEnds": ["sites"]}
        c["interfaces"] += [
            {"name": "desk0", "type": "ethernet", "mode": "none"},
            {"name": "vx-desk", "type": "vxlan", "mode": "none", "tunnel": {**evpn, "id": 100}},
            {"name": "stretch", "type": "bridge", "mode": "static", "addresses": ["10.50.0.1/24"], "members": ["desk0", "vx-desk"]},
            {"name": "red-sites", "type": "vxlan", "mode": "none", "tunnel": {**evpn, "id": 4000}}]
        c["vrfs"][0]["interfaces"].append("red-sites")
        c["vrfs"][0]["routes"] = [{"destination": "0.0.0.0/0", "gateway": "10.77.0.10"}]
        c["vrfs"][0]["routing"] = {"bgp": {"as": 65001, "redistribute": ["connected"], "networks": ["0.0.0.0/0"]}}
        c["routing"] = {"routerId": "10.0.0.1", "bgp": {"as": 65001, "neighbors": [
            {"address": "10.0.12.2", "as": 65002, "evpn": True},
            {"address": "198.18.0.1", "as": 65001, "source": "10.0.12.1", "evpn": True, "routeReflectorClient": True}]}}
        zone(c, "stretched", "stretch"); zone(c, "redsites", "red-sites")
        allow(c, "inside", "stretched"); allow(c, "reda", "redsites")
    state["before"] = {k: copy.deepcopy(v) for k, v in api("GET", "/config/draft")["config"].items() if k in ("interfaces", "vrfs", "routing", "zones", "policies", "addresses")}
    apply(f)
    if state["frr"] is None:
        state["frr"] = open(f"{tmp}/root/etc/frr/frr.conf").read()
        frr("fw", state["frr"])
        time.sleep(3)
        reload("fw")
    site("peer", "10.0.12.2", 2, 65002)
    site("line2", "198.18.0.1", 3, 65001)
    show = lambda ns, what: sh(f"vtysh -N {ns} -c 'show {what}'", ns, check=False).stdout
    answers()
    try:
        for n in (2, 3):
            wait(lambda: pings("desk", f"10.50.0.{n}"), f"the stretched network at site {n}", 60)
            assert pings("lan", f"10.50.0.{n}"), f"no way from inside to site {n}"
            assert not reaches(("peer", "line2")[n - 2], "192.168.1.10"), "it lets traffic in"
            wait(lambda: pings("reda", f"10.6{n}.0.1"), f"the VRF at site {n}", 30)
            wait(lambda: pings("reda", f"2001:db8:6{n}::1"), f"the VRF at site {n} over IPv6", 30)
            assert not pings("redb", f"10.6{n}.0.1"), "no policy allows this"
            assert not pings("lan", f"10.6{n}.0.1"), "the VRF leaks"
        # Not allowed, but it tells the firewall the address of the desk.
        wait(lambda: pings("desk", "10.50.0.1") or any("10.50.0.10" in d["addresses"] for d in api("GET", "/status/evpn")["devices"]), "the address of the desk", 60)
        st = api("GET", "/status/evpn")
        nets = {x["id"]: x for x in st["networks"]}
        assert nets[100]["type"] == "bridged" and nets[100]["bridge"] == "stretch" and nets[100]["farEnds"] == ["10.0.12.2", "198.18.0.1"] and nets[100]["up"], nets
        assert nets[4000]["type"] == "routed" and nets[4000]["interface"] == "red-sites" and nets[4000]["vrf"] == "red" and nets[4000]["farEnds"] == ["10.0.12.2", "198.18.0.1"], nets
        where = {a: d.get("farEnd") for d in st["devices"] for a in d["addresses"]}
        assert where.get("10.50.0.2") == "10.0.12.2" and "10.50.0.10" in where and where["10.50.0.10"] is None, st["devices"]
        assert {r["hops"][0]["interface"] for r in api("GET", "/status/routes?table=red&protocol=bgp")["routes"]} == {"red-sites"}
        assert "default" in sh("ip route show vrf red", "peer").stdout, "the way to the internet is not announced"
        # A site learns of the others through this firewall, with their own address.
        assert '"nexthops":[{"ip":"10.0.12.2"' in "".join(show("line2", "bgp l2vpn evpn route type multicast json").split()), "routes are not passed on, or with a wrong next hop"
        # Large packets must fit, also over the routed one.
        listen("line2", 81, "listen-shop")
        assert sh("sh -c 'head -c 3000000 /dev/zero | nc -N -w 5 10.50.0.3 81'", "lan", check=False).returncode == 0, "large packets do not fit"
    except Exception as e:
        raise RuntimeError(f"{e}\n" + "".join(f"--- {ns} {w}\n" + show(ns, w) for ns in ("fw", "peer", "line2") for w in ("bgp l2vpn evpn summary", "evpn vni detail", "bgp l2vpn evpn", "evpn mac vni all json", "evpn arp-cache vni all json", "evpn next-hops vni all json", "ip route vrf red"))
                           + sh("ip -d link", "fw").stdout + sh("bridge fdb", "fw").stdout + sh("nft list chain inet kvguard input", "fw", check=False).stdout)
    assert forged("peer", "02:00:00:00:00:77"), "the test of forged packets proves nothing"
    assert not forged("wan", "02:00:00:00:00:78"), "anyone can send into the tunnel"
    # A site that is gone is forgotten, and nothing stays when the feature is off.
    sh("ip link set eth0 down", "peer")
    try:
        wait(lambda: not pings("desk", "10.50.0.2") and pings("desk", "10.50.0.3"), "only the other site", 20)
    finally:
        sh("ip link set eth0 up", "peer")
    apply(lambda c: c.update(state["before"], routing=state["before"].get("routing")))
    links = sh("ip -br link", "fw").stdout
    assert "vx-desk" not in links and "evpn-" not in links and "red-sites" not in links, links
    assert "vni" not in show("fw", "running-config"), "settings stay behind"
    assert api("GET", "/status/evpn")["networks"] == [] and pings("reda", "192.168.1.1")


def stop():
    for ns in ("fw", "peer", "line2"):
        if os.path.exists(f"/etc/frr/{ns}"):
            sh(f"{FRR}frrinit.sh stop {ns}", ns, check=False, timeout=60)
    for n in NS:
        subprocess.run(["ip", "netns", "del", n], capture_output=True)


tests = (t_vrf, t_protocols, t_neighbors, t_route_tags, t_policy_routes, t_traffic_tags, t_tunnels, t_evpn)
