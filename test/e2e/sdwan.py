"""Tests of SD-WAN, for run.py: three firewalls, each with its own kvguardd and
systemd-networkd, and an internet between them.

  hq     the hub, with two lines
  west   an ordinary site with two lines, fiber and lte
  south  an ordinary site with one line and no address of its own

Each has a host inside: hq-in, west-in and south-in. In the internet,
198.51.100.7 answers, and 198.51.100.9 is what the lines are measured with.
"""
import glob, http.client, json, os, shlex, shutil, socket, statistics, subprocess, sys, time, traceback
from __main__ import args, bins, has_flowtable, listen, named, pings, reaches, seen_as, sh, spawn, tmp, wait

NET = "inet"
LAN = {"hq": "10.1.0", "west": "10.2.0", "south": "10.3.0"}
LAN6 = {"hq": "fd00:1:", "west": "fd00:2:", "south": "fd00:3:"}
LINES = {"hq": {"isp1": "198.18.1", "isp2": "198.18.2"}, "west": {"fiber": "198.18.3", "lte": "198.18.4"}, "south": {"dsl": "198.18.5"}}
NS = [NET] + [n for s in LAN for n in (s, s + "-in")]
here = os.path.dirname(os.path.abspath(__file__))


class Firewall:
    def __init__(self, name):
        self.name, self.dir, self.networkd, self.files = name, f"{tmp}/{name}", None, None
        # networkd reads what kvguardd writes, and sees nothing of this machine.
        for d in ("root/etc/systemd/network", "conf.d", "run"):
            os.makedirs(f"{self.dir}/{d}", exist_ok=True)
        shutil.copy(here + "/../../packaging/files/networkd.conf", f"{self.dir}/conf.d/")
        os.makedirs("/etc/systemd/networkd.conf.d", exist_ok=True)
        os.makedirs("/etc/systemd/network", exist_ok=True)
        self.start()

    def start(self):
        name, ports = self.name, ",".join([*LINES[self.name], "lan"])
        self.process = spawn([args.kvguardd, "-state", f"{self.dir}/state", "-run", f"{self.dir}/run", "-log", f"{self.dir}/log", "-root", f"{self.dir}/root",
               "-services=false", "-tunnels", f"-fast-path={'true' if has_flowtable() else 'false'}", "-ports", ports], name, f"kvguardd-{name}")
        wait(self.ready, f"kvguardd at {name}", 60)

    def ready(self):
        try:
            return self.api("GET", "/status")
        except OSError:
            return False

    def api(self, method, path, body=None):
        c = http.client.HTTPConnection("kvguard")
        c.sock = socket.socket(socket.AF_UNIX)
        c.sock.settimeout(60)
        c.sock.connect(f"{self.dir}/run/api.sock")
        c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        out = json.loads(data) if data else None
        if r.status >= 300:
            raise RuntimeError(f"{self.name} {method} {path}: {r.status} {out}")
        return out

    def commit(self, change):
        d = self.api("GET", "/config/draft")
        change(d["config"])
        d = self.api("PUT", "/config/draft", {"revision": d["revision"], "config": d["config"]})
        assert not d["problems"], d["problems"]
        self.api("POST", "/config/commit", {"revision": d["revision"]})
        files = {f: open(f).read() for f in glob.glob(f"{self.dir}/root/etc/systemd/network/*")}
        if files != self.files:
            self.files = files
            if self.networkd:
                self.networkd.terminate(); self.networkd.wait()
            script = (f"mount --make-rprivate / && mount --bind {self.dir}/root/etc/systemd/network /etc/systemd/network && mount --bind {self.dir}/conf.d /etc/systemd/networkd.conf.d"
                      " && mkdir -p /run/systemd /run/udev && mount -t tmpfs tmpfs /run/systemd && mount -t tmpfs tmpfs /run/udev && mkdir /run/udev/data"
                      " && for i in $(seq 300); do echo I:1 > /run/udev/data/n$i; done && exec /lib/systemd/systemd-networkd")
            self.networkd = spawn(["unshare", "-m", "sh", "-c", script], self.name, f"networkd-{self.name}")

    def status(self):
        return self.api("GET", "/status/sdwan")

    def line(self, name):
        return named(self.status()["lines"], name)["measure"]

    def uses(self, to, route=None):
        return next(c["ways"] for c in self.status()["choices"] if c["to"] == to and c.get("policyRoute") == route)


fw = {}


def start():
    for n in NS:
        sh(f"ip netns del {n}", check=False)
        sh(f"ip netns add {n}")
        sh("ip link set lo up", n)
        sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0", n)
    for m in ("tcp_bbr", "nft_socket", "nft_tproxy", "nft_hash", "nft_fib_inet", "wireguard", "sch_netem"):
        sh(f"modprobe {m}", check=False)
    for a in ("198.51.100.7/32", "198.51.100.8/32", "198.51.100.9/32"):
        sh(f"ip addr add {a} dev lo", NET)
    for port in (80, 5060):
        listen(NET, port, f"listen-{NET}-{port}")
    for s, lines in LINES.items():
        for l, net in lines.items():
            sh(f"ip link add {l} netns {s} type veth peer name {s}-{l} netns {NET}")
            sh(f"ip addr add {net}.1/24 dev {s}-{l}", NET); sh(f"ip link set {s}-{l} up", NET)
        sh(f"ip link add lan netns {s} type veth peer name eth0 netns {s}-in")
        sh(f"ip addr add {LAN[s]}.10/24 dev eth0", s + "-in"); sh("ip link set eth0 up", s + "-in")
        sh(f"ip route add default via {LAN[s]}.1", s + "-in")
        sh(f"ip addr add {LAN6[s]}:10/64 dev eth0 nodad", s + "-in"); sh(f"ip -6 route add default via {LAN6[s]}:1", s + "-in")
        listen(s + "-in", 80, f"listen-{s}")
        for line in open(here + "/../../packaging/files/sysctl.conf"):
            if "=" in line and not line.startswith("#") and "conntrack_max" not in line and "netdev_max" not in line:
                sh("sysctl -qw " + line.replace(" ", ""), s, check=False)
        fw[s] = Firewall(s)
    echo("hq-in", 7000); echo("hq-in", 5060); echo("west-in", 7000)

    def basic(s):
        def f(c):
            for i in c["interfaces"]:
                if i["name"] == "lan":
                    i.update(mode="static", addresses=[f"{LAN[s]}.1/24", f"{LAN6[s]}:1/64"])
                else:
                    i.update(mode="static", addresses=[f"{LINES[s][i['name']]}.2/24"])
            named(c["zones"], "outside")["interfaces"] = [*LINES[s]]
            named(c["zones"], "inside").update(interfaces=["lan"], access=["ping", "https"])
            c["dhcp"] = []
            first = next(iter(LINES[s]))
            c["routes"].append({"destination": "0.0.0.0/0", "gateway": f"{LINES[s][first]}.1"})
            c["zones"].append({"name": "sites", "interfaces": []})
            c["services"].append({"name": "calls", "protocol": "tcp", "ports": ["5060"]})
            for a, b in (("inside", "sites"), ("sites", "inside")) + ((("sites", "sites"), ("sites", "outside")) if s == "hq" else ()):
                c["policies"].append({"name": f"{a}-{b}", "from": a, "to": b, "action": "allow"})
            c["sdwan"] = {"name": s, "zone": "sites", "intervalMs": 200, "defaultLines": [*LINES[s]], "lines": [
                {"name": l, "interface": l, "gateway": f"{net}.1", "number": n + 1, "targets": ["198.51.100.9"]} for n, (l, net) in enumerate(LINES[s].items())]}
        return f
    print("  three firewalls run", flush=True)
    for s in fw:
        fw[s].commit(basic(s))
    keys = {s: fw[s].status()["publicKey"] for s in fw}
    sites = [
        {"name": "hq", "publicKey": keys["hq"], "hub": 1, "networks": ["10.1.0.0/24", "fd00:1::/64"], "lines": [{"number": "1", "address": "198.18.1.2"}, {"number": "2", "address": "198.18.2.2"}]},
        {"name": "west", "publicKey": keys["west"], "networks": ["10.2.0.0/24", "fd00:2::/64"], "lines": [{"number": "1"}, {"number": "2"}]},
        {"name": "south", "publicKey": keys["south"], "networks": ["10.3.0.0/24", "fd00:3::/64"], "lines": [{"number": "1"}]},
    ]
    for s in fw:
        fw[s].commit(lambda c: c["sdwan"].update(sites=sites))
    wait(lambda: all(t["measure"]["state"] == "up" for s in fw for t in fw[s].status()["tunnels"]), "the tunnels", 60)
    wait(lambda: reaches("hq-in", "10.2.0.10") and reaches("west-in", "10.1.0.10"), "the sites", 30)
    print("  they reach each other", flush=True)


def explain(e):
    """Adds the state of a firewall to a failure."""
    out = ["".join(traceback.format_exception(e))]
    for s in ("west", "hq"):
        out.append(json.dumps([fw[s].status(), fw[s].api("GET", "/status/acceleration")]))
        for cmd in ("ip rule", "ip route show table all proto 201", "wg show", "conntrack -L", "nft list ruleset", "ip -br address"):
            text = sh(cmd, s, check=False).stdout
            out.append(f"-- {s}: {cmd}\n" + text[-6000:])
    return RuntimeError("\n".join(out))


def explained(f):
    def g():
        try:
            f()
        except Exception as e:
            raise explain(e) from e
    g.__doc__, g.__name__ = f.__doc__, f.__name__
    return g


def cut(line, on=True):
    """Lets everything on a line disappear, somewhere at the provider."""
    sh(f"tc qdisc replace dev {line} root netem loss 100%" if on else f"tc qdisc del dev {line} root", NET, check=on)
    if on:
        sh(f"ip netns exec {NET} nft 'table inet cut-{line} {{ chain c {{ type filter hook prerouting priority -300; iifname \"{line}\" drop; }}; }}'")
    else:
        sh(f"nft delete table inet cut-{line}", NET)


class Stream:
    """A connection that sends all the time, both ways, and knows its longest pause."""
    server = ("import socketserver\n"
              "class H(socketserver.BaseRequestHandler):\n"
              " def handle(self):\n"
              "  while d := self.request.recv(100): self.request.sendall(d)\n"
              "class S(socketserver.ThreadingTCPServer): allow_reuse_address=True; daemon_threads=True\n"
              "S(('0.0.0.0',{port}),H).serve_forever()\n")
    client = ("import socket,sys,time\n"
              "s=socket.create_connection((sys.argv[1],int(sys.argv[2])),5); s.settimeout(60); last=time.time()\n"
              "s.setsockopt(6,1,1)\n"
              "while True:\n"
              " s.sendall(b'x'); assert s.recv(100); now=time.time(); print(round(now-last,2),flush=True); last=now; time.sleep(0.05)\n")

    def __init__(self, ns, to, port):
        self.log = f"{tmp}/stream-{time.time()}"
        self.p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c", self.client, to, str(port)], stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        wait(lambda: self.gaps(), "the first answer", 10)

    def gaps(self):
        return [float(l) for l in open(self.log).read().split("\n")[:-1]]

    def going(self):
        n = len(self.gaps())
        time.sleep(1)
        return self.p.poll() is None and len(self.gaps()) > n

    def stop(self):
        self.p.terminate(); self.p.wait()


def echo(ns, port):
    spawn([sys.executable, "-c", Stream.server.replace("{port}", str(port))], ns, f"echo-{ns}-{port}")
    wait(lambda: sh(f"ss -Hltn sport = :{port}", ns).stdout, "the echo server")


def steer(c, *routes):
    "gives the site these policies that choose a way out, and no others"
    c["policies"] = [{**r, "action": "continue"} for r in routes] + [p for p in c["policies"] if not p.get("wayOut")]


@explained
def t_sites():
    "sites reach each other through tunnels, over the hub where there is no direct way, as policies allow"
    west, hq = fw["west"], fw["hq"]
    assert len(west.status()["tunnels"]) == 4 and len(hq.status()["tunnels"]) == 6
    assert seen_as("west-in", "10.1.0.10", 80) == "10.2.0.10"
    assert seen_as("hq-in", "10.2.0.10", 80) == "10.1.0.10"
    assert seen_as("west-in", "10.3.0.10", 80) == "10.2.0.10", "through the hub"
    assert west.uses("south") == ["fiber (sdw1-1-1) through hq"], west.uses("south")
    assert not reaches("west-in", "10.1.0.1", 4443), "the firewall itself is not open to other sites"
    # The hub cannot pretend to be a machine inside the site.
    sh("ip addr add 10.2.0.99/32 dev lo", "hq")
    assert sh("ping -c 1 -W 1 -I 10.2.0.99 10.2.0.10", "hq", check=False).returncode != 0
    sh("ip addr del 10.2.0.99/32 dev lo", "hq")
    # Turned off at the hub, nothing passes.
    def off(c): named(c["policies"], "sites-sites").update(disabled=True)
    hq.commit(off)
    assert not reaches("west-in", "10.3.0.10")
    hq.commit(lambda c: named(c["policies"], "sites-sites").pop("disabled"))
    assert reaches("west-in", "10.3.0.10")
    assert sh("ping -c 1 -W 2 10.1.0.10", "west").returncode == 0, "from the firewall itself"
    assert sh("sh -c 'head -c 3000000 /dev/zero | nc -N -w 5 10.1.0.10 80'", "west-in", check=False).returncode == 0, "large packets do not fit"


@explained
def t_line_down():
    "when a line stops working, internet traffic takes the next one and connections between sites go on"
    west = fw["west"]
    line = lambda ns="west-in": seen_as(ns, "198.51.100.7", 80)
    assert line() == "198.18.3.2", line()
    out, back = Stream("west-in", "10.1.0.10", 7000), Stream("hq-in", "10.2.0.10", 7000)
    cut("west-fiber")
    began = time.time()
    wait(lambda: west.line("fiber")["state"] == "down", "the line to count as down", 20)
    found = time.time() - began
    wait(lambda: line() == "198.18.4.2", "the other line", 20)
    took = time.time() - began
    assert west.line("fiber")["state"] == "down" and west.line("lte")["state"] == "up"
    # The firewall itself, too.
    assert seen_as("west", "198.51.100.7", 80) == "198.18.4.2"
    # On a slow machine, TCP may wait long for its next attempt.
    wait(lambda: out.going() and back.going(), "the connections between sites", 40)
    print(f"  the internet came back after {took:.1f} s, {found:.1f} s to find out, the longest pause between sites was {max(out.gaps() + back.gaps()):.1f} s")
    assert max(out.gaps() + back.gaps()) < 30
    assert any("lte" in w for w in west.uses("hq")), west.uses("hq")
    cut("west-fiber", False)
    wait(lambda: line() == "198.18.3.2", "the first line again", 20)
    wait(lambda: any("fiber" in w for w in west.uses("hq")), "the first tunnel again", 20)
    wait(lambda: out.going() and back.going(), "the connections between sites, back on the first line", 40)
    out.stop(); back.stop()


@explained
def t_quality():
    "calls leave a slow line while other traffic stays, also inside a running connection"
    west = fw["west"]
    def f(c):
        c["sdwan"]["qualities"] = [{"name": "voice", "latencyMs": 100}]
        steer(c, {"name": "calls", "from": "inside", "services": ["calls"], "wayOut": {"lines": ["fiber", "lte"], "quality": "voice"}})
    west.commit(f)
    calls = lambda: seen_as("west-in", "198.51.100.7", 5060)
    wait(lambda: calls() == "198.18.3.2", "the rules", 10)
    call, other = Stream("west-in", "10.1.0.10", 5060), Stream("west-in", "10.1.0.10", 7000)
    sh("tc qdisc replace dev west-fiber root netem delay 150ms", NET)
    wait(lambda: calls() == "198.18.4.2", "calls to change the line", 20)
    assert seen_as("west-in", "198.51.100.7", 80) == "198.18.3.2", "other traffic must stay"
    wait(lambda: "lte" in west.uses("hq", "calls")[0], "the tunnel for calls", 20)
    # TCP needs a moment to get used to it.
    typical = lambda stream: statistics.median(stream.gaps()[-7:])
    try:
        wait(lambda: call.going() and other.going() and typical(call) < 0.15 < typical(other), "the call alone to run over the fast line", 20)
    finally:
        print("  last answers of the call:", call.gaps()[-20:], "and of the other connection:", other.gaps()[-7:])
    assert max(call.gaps()) < 15, f"the call paused {max(call.gaps())} s"
    call.stop(); other.stop()
    sh("tc qdisc del dev west-fiber root", NET)
    wait(lambda: calls() == "198.18.3.2", "calls to return", 40)


@explained
def t_steering():
    "steering rules send tagged traffic and traffic with a bandwidth over their lines, and tunnels carry the priority outside"
    west = fw["west"]
    before = west.api("GET", "/config/draft")["config"]
    def f(c):
        steer(c)  # a policy of an earlier test that chooses a way out comes before these rules
        c["services"].append({"name": "web", "protocol": "tcp", "ports": ["80"]})
        c["tags"] = [{"name": "voice", "number": 7, "dscp": "ef"}]
        c["tagging"] = [{"name": "calls", "from": "inside", "services": ["calls"], "tag": "voice"}]
        c["bandwidths"] = [{"name": "copies", "priority": "low"}]
        c["policies"][:0] = [{"name": f"copies-{z}", "from": "inside", "to": z, "action": "continue", "services": ["web"], "bandwidth": "copies"} for z in ("outside", "sites")]
        c["sdwan"]["steering"] = [{"name": "calls", "tags": ["voice"], "lines": ["lte"]}]
    west.commit(f)
    line = lambda port: seen_as("west-in", "198.51.100.7", port)
    wait(lambda: line(5060) == "198.18.4.2", "tagged traffic to take the line", 20)
    assert line(80) == "198.18.3.2", "other traffic must stay"
    outside = lambda dscp: int(sh(f"nft list counter inet classes {dscp}", NET).stdout.split("packets ")[1].split()[0])
    rules = "".join(f'iifname "west-lte" udp sport 51900-51979 ip dscp {d} counter name {d}; ' for d in ("ef", "cs1"))
    sh("nft 'table inet classes { counter ef { }; counter cs1 { }; chain f { type filter hook prerouting priority 0; " + rules + "}; }'", NET)
    try:
        west.commit(lambda c: c["sdwan"]["steering"].append({"name": "copies", "bandwidths": ["copies"], "lines": ["lte"]}))
        wait(lambda: line(80) == "198.18.4.2", "traffic with the bandwidth to take the line", 20)
        for dscp, port in (("ef", 5060), ("cs1", 80)):
            wait(lambda: reaches("west-in", "10.1.0.10", port) and outside(dscp) > 0, f"{dscp} outside the tunnel", 20)
        choices = {(c.get("policyRoute"), c.get("steering")) for c in west.status()["choices"]}
        assert {(None, "calls"), ("copies-outside", "copies"), ("copies-sites", "copies")} <= choices, choices
        west.commit(lambda c: c["sdwan"].update(hideDscp=True))
        time.sleep(4)
        seen = outside("ef"), outside("cs1")
        assert reaches("west-in", "10.1.0.10", 5060) and reaches("west-in", "10.1.0.10", 80)
        assert (outside("ef"), outside("cs1")) == seen, "the priority is still outside"
    finally:
        sh("nft delete table inet classes", NET)
        west.commit(lambda c: (c.clear(), c.update(before)))
    wait(lambda: line(5060) == "198.18.3.2", "the first line again", 20)


@explained
def t_share():
    "connections are divided over the lines, and all use the one that is left when the other fails"
    west = fw["west"]
    def f(c): steer(c, {"name": "all", "from": "inside", "wayOut": {"lines": ["fiber", "lte"], "prefer": "share"}})
    west.commit(f)
    seen = lambda n=30: {seen_as("west-in", "198.51.100.7", 80) for _ in range(n)}
    wait(lambda: seen() == {"198.18.3.2", "198.18.4.2"}, "both lines", 30)
    assert reaches("west-in", "10.1.0.10") and reaches("west-in", "10.3.0.10")
    cut("west-lte")
    wait(lambda: west.line("lte")["state"] == "down", "the line to fail", 15)
    time.sleep(1)
    assert seen() == {"198.18.3.2"}
    # Traffic that may only use this line does not take the other one, also
    # while the service starts again.
    def g(c):
        c["addresses"].append({"name": "only-lte", "type": "static", "values": ["198.51.100.8"]})
        steer(c, {"name": "only", "from": "inside", "destinations": ["only-lte"], "wayOut": {"lines": ["lte"], "strict": True}})
    west.commit(g)
    assert not reaches("west-in", "198.51.100.8") and reaches("west-in", "198.51.100.7")
    west.process.terminate(); west.process.wait()
    assert not reaches("west-in", "198.51.100.8")
    west.start()
    assert not reaches("west-in", "198.51.100.8") and reaches("west-in", "198.51.100.7")
    cut("west-lte", False)
    wait(lambda: seen_as("west-in", "198.51.100.8", 80) == "198.18.4.2", "the only line to return", 15)
    wait(lambda: west.line("lte")["state"] == "up", "the line to return", 15)


@explained
def t_through_hub():
    "a site uses the internet connection of the hub, and drops nothing on the way"
    west = fw["west"]
    def f(c):
        c["addresses"].append({"name": "seen-by-hq", "type": "static", "values": ["198.51.100.8"]})
        steer(c, {"name": "central", "from": "inside", "destinations": ["seen-by-hq"], "wayOut": {"site": "hq", "strict": True}})
        c["policies"].append({"name": "out-sites", "from": "inside", "to": "sites", "action": "allow"})
    west.commit(f)
    wait(lambda: seen_as("west-in", "198.51.100.8", 80) == "198.18.1.2", "the way through the hub", 15)
    assert seen_as("west-in", "198.51.100.7", 80) == "198.18.3.2", "other traffic must not go there"
    def none(c):
        steer(c)
        c["policies"] = [p for p in c["policies"] if p["name"] != "out-sites"]
        del c["sdwan"]
        c["zones"] = [z for z in c["zones"] if z["name"] != "sites"]
        c["policies"] = [p for p in c["policies"] if "sites" not in (p["from"], p["to"])]
    west.commit(none)
    wait(lambda: not sh("ip route show table all proto 201", "west").stdout and "sdw" not in sh("ip -br link", "west").stdout and "32700:" not in sh("ip rule", "west").stdout, "everything to be gone", 60)
    assert seen_as("west-in", "198.51.100.7", 80) == "198.18.3.2"


@explained
def t_mobile_line():
    "a 4G modem works as a line and as a backup, and traffic that must use another line never takes it"
    if not (os.path.exists(f"{bins}/fakemodem") and shutil.which("dbus-daemon")):
        raise RuntimeError("build fakemodem and install dbus-daemon first")
    west = fw["west"]
    before = west.api("GET", "/config/draft")["config"]
    line = lambda to="198.51.100.7": seen_as("west-in", to, 80)
    sh(f"ip link add wwan0 netns west type veth peer name west-cell netns {NET}")
    sh("ip addr add 100.64.9.1/24 dev west-cell", NET); sh("ip link set west-cell up", NET)
    modem = spawn([f"{bins}/fakemodem"], "west", "fakemodem-west")
    def f(c):
        c["interfaces"].append({"name": "wwan0", "type": "mobile", "mode": "none", "mobile": {"pin": "1234"}})
        named(c["zones"], "outside")["interfaces"].append("wwan0")
        c["addresses"].append({"name": "only-cell", "type": "static", "values": ["198.51.100.8"]})
        steer(c, {"name": "cell", "from": "inside", "destinations": ["only-cell"], "wayOut": {"lines": ["cell"], "strict": True}})
        c["sdwan"]["lines"].append({"name": "cell", "interface": "wwan0", "number": 3, "targets": ["198.51.100.9"]})
        c["sdwan"]["defaultLines"] = ["fiber", "lte", "cell"]
    west.commit(f)
    wait(lambda: west.line("cell")["state"] == "up", "the mobile line", 60)
    wait(lambda: line("198.51.100.8") == "100.64.9.2", "the policy route over the mobile line", 15)
    assert line() == "198.18.3.2", line()
    # A new data connection takes the address and all routes away for a moment.
    modem.terminate(); modem.wait()
    wait(lambda: west.line("cell")["state"] == "down", "the mobile line to fail", 30)
    modem = spawn([f"{bins}/fakemodem"], "west", "fakemodem-west")
    wait(lambda: west.line("cell")["state"] == "up" and line("198.51.100.8") == "100.64.9.2", "the mobile line again", 60)
    cut("west-fiber"); cut("west-lte")
    wait(lambda: line() == "100.64.9.2", "the mobile line to take over", 30)
    cut("west-fiber", False); cut("west-lte", False)
    wait(lambda: line() == "198.18.3.2", "the first line again", 30)
    # Where SD-WAN does not decide, it takes over while a monitor is down. Nothing listens there.
    def g(c):
        c["sdwan"]["defaultLines"] = []
        c["monitors"] = [{"name": "main", "type": "tcp", "target": "198.51.100.9", "port": 8199, "interface": "fiber", "intervalSeconds": 2, "failures": 2}]
        named(c["interfaces"], "wwan0")["mobile"]["monitor"] = "main"
        steer(c, {"name": "never-cell", "from": "inside", "destinations": ["only-cell"], "wayOut": {"gateway": "198.18.3.1", "strict": True}})
    west.commit(g)
    wait(lambda: line() == "100.64.9.2", "the takeover", 60)
    assert line("198.51.100.8") == "198.18.3.2", "strict traffic left over the mobile connection"
    assert reaches("west-in", "10.2.0.1", 4443), "the firewall itself is out of reach"
    west.commit(lambda c: (c.clear(), c.update(before)))
    wait(lambda: line() == "198.18.3.2", "the main line", 30)
    wait(lambda: all(t["measure"]["state"] == "up" for t in west.status()["tunnels"]), "the tunnels again", 60)
    modem.terminate(); modem.wait()
    sh("ip link del wwan0", "west")


class Accelerated:
    """Turns acceleration on at all sites, and off again."""
    def __init__(self, **more):
        self.more = more

    def __enter__(self):
        self.procs = {}
        for s in fw:
            fw[s].commit(lambda c: c["sdwan"].update(acceleration={"enabled": True, **self.more}))
            self.run(s)
        self.ready()
        return self

    def run(self, s):
        os.makedirs(f"{fw[s].dir}/root/run/kvguard-accelerate", exist_ok=True)
        self.procs[s] = spawn([f"{bins}/kvguard-accelerate", "-config", f"{fw[s].dir}/root/etc/kvguard/generated/accelerate.json",
                               "-socket", f"{fw[s].dir}/root/run/kvguard-accelerate/control.sock"], s, f"accelerate-{s}")

    def end(self, s):
        self.procs[s].terminate(); self.procs[s].wait()

    def ready(self):
        wait(lambda: all(x["ready"] for s in fw for x in self.status(s)["sites"]) and all("sdw1" in (r := sh("nft list chain inet kvguard accelerated_sites", s).stdout) or "sdw0" in r for s in fw), "the proxies to find each other", 60)

    def status(self, s):
        return fw[s].api("GET", "/status/acceleration")

    def totals(self):
        time.sleep(2.5)  # the firewall asks its proxy once a second
        return {s: self.status(s)["total"] for s in fw}

    def __exit__(self, *_):
        for s in fw:
            self.end(s)
            fw[s].commit(lambda c: c["sdwan"].pop("acceleration", None))


digest = ("import hashlib,socketserver\n"
          "class H(socketserver.StreamRequestHandler):\n"
          " def handle(self):\n"
          "  h=hashlib.sha256(); n=0\n"
          "  while d := self.rfile.read(65536): h.update(d); n+=len(d); self.wfile.write(d)\n"
          "  self.wfile.write(h.digest())\n"
          "class S(socketserver.ThreadingTCPServer): allow_reuse_address=True; daemon_threads=True\n"
          "S(('0.0.0.0',7100),H).serve_forever()\n")
exchange = ("import hashlib,os,socket,sys,threading\n"
            "n=int(sys.argv[2]); d=(os.urandom(n//2)+b'the same thing over and over '*(n//58)); s=socket.create_connection((sys.argv[1],7100),10); s.settimeout(50)\n"
            "def send(): s.sendall(d); s.shutdown(1)\n"
            "threading.Thread(target=send).start(); got=b''.join(iter(lambda: s.recv(65536), b''))\n"
            "assert got == d + hashlib.sha256(d).digest(), (len(got), len(d))\n")
serve = ("import os,socketserver\n"
         "class H(socketserver.BaseRequestHandler):\n"
         " def handle(self): self.request.sendall(os.urandom(int(self.request.recv(100))))\n"
         "class S(socketserver.ThreadingTCPServer): allow_reuse_address=True; daemon_threads=True\n"
         "S(('0.0.0.0',7200),H).serve_forever()\n")
fetch = ("import socket,sys,time\n"
         "s=socket.socket(); s.settimeout(100); t=time.time(); s.connect((sys.argv[1],7200)); s.sendall(sys.argv[2].encode()); n=0\n"
         "while d := s.recv(1<<20): n+=len(d)\n"
         "assert n == int(sys.argv[2]), n\n"
         "print(time.time()-t)\n")


def python(code, ns, *a):
    return sh(f"{sys.executable} -c {shlex.quote(code)} " + " ".join(map(str, a)), ns, timeout=110).stdout


@explained
def t_acceleration():
    "accelerated connections arrive whole with their own addresses, follow the policies, and go on without a proxy"
    hq, west = fw["hq"], fw["west"]
    spawn([sys.executable, "-c", digest], "hq-in", "digest")
    wait(lambda: sh("ss -Hltn sport = :7100", "hq-in").stdout, "the server")
    with Accelerated() as a:
        def grows(sites, f):
            before = a.totals()
            got = f()
            after = a.totals()
            assert all(after[s] > before[s] for s in sites), ("not accelerated", before, after)
            return got
        assert grows(["west", "hq"], lambda: seen_as("west-in", "10.1.0.10", 80)) == "10.2.0.10"
        assert grows(["west", "hq"], lambda: seen_as("hq-in", "10.2.0.10", 80)) == "10.1.0.10"
        assert grows(["west", "hq", "south"], lambda: seen_as("west-in", "10.3.0.10", 80)) == "10.2.0.10", "through the hub"
        assert grows(["west", "hq"], lambda: seen_as("hq-in", "fd00:2::10", 80)) == "fd00:1::10"
        assert grows(["west", "hq", "south"], lambda: seen_as("west-in", "fd00:3::10", 80)) == "fd00:2::10", "IPv6 through the hub"
        before = a.status("west")
        for n in (1000, 6_000_000):
            grows(["west", "hq"], lambda: python(exchange, "west-in", "10.1.0.10", n))
        after = a.status("west")
        for way in ("sent", "received"):
            was, on = (after[way][k] - before[way][k] for k in ("bytes", "onLine"))
            assert was > 6_000_000 and on < was * 0.6, (way, was, on)
        assert "sdw0-fast" in sh("ip -br link", "west").stdout
        assert seen_as("west-in", "198.51.100.7", 80) == "198.18.3.2", "the internet"
        assert pings("west-in", "10.1.0.10")
        # The far side still decides, and what it refuses does not get through.
        def off(c): named(c["policies"], "sites-inside").update(disabled=True)
        hq.commit(off)
        assert not seen_as("west-in", "10.1.0.10", 80)
        hq.commit(lambda c: named(c["policies"], "sites-inside").pop("disabled"))
        assert seen_as("west-in", "10.1.0.10", 80) == "10.2.0.10"
        def hub(c): named(c["policies"], "sites-sites").update(disabled=True)
        hq.commit(hub)
        assert not seen_as("west-in", "10.3.0.10", 80), "the hub refuses it"
        hq.commit(lambda c: named(c["policies"], "sites-sites").pop("disabled"))
        # Nobody else gets at the proxy, and tagged packets from inside do no harm.
        assert not reaches("west-in", "10.2.0.1", 28010) and not reaches("inet", "198.18.3.2", 28010)
        # Without the proxy here, and without the one there.
        for s in ("west", "hq"):
            a.end(s)
            began = time.time()
            wait(lambda: seen_as("west-in", "10.1.0.10", 80) == "10.2.0.10", "connections without the proxy of " + s, 15)
            print(f"  back {time.time() - began:.1f} s after the proxy of {s} ended")
            a.run(s)
            a.ready()
        grows(["west", "hq"], lambda: seen_as("west-in", "10.1.0.10", 80))
        # What is left out stays out.
        west.commit(lambda c: c["sdwan"]["acceleration"].update(exceptServices=["calls"]))
        before = a.totals()
        assert reaches("west-in", "10.1.0.10", 5060) and a.totals() == before
        assert "10.1.0.10" not in sh("conntrack -L -w 2 -p tcp --dport 5060", "west", check=False).stdout
    assert seen_as("west-in", "10.1.0.10", 80) == "10.2.0.10"
    assert "sdw0-fast" not in sh("ip -br link", "west").stdout and "lookup 531" not in sh("ip rule", "west").stdout


@explained
def t_acceleration_speed():
    "acceleration saves a round trip and is much faster when packets get lost"
    spawn([sys.executable, "-c", serve], "hq-in", "serve")
    wait(lambda: sh("ss -Hltn sport = :7200", "hq-in").stdout, "the server")
    lines = [f"{s}-{l}" for s in ("hq", "west") for l in LINES[s]]
    size = 3_000_000
    def measure():
        for l in lines:
            sh(f"tc qdisc replace dev {l} root netem limit 10000 delay 200ms", NET)
        small = statistics.median(float(python(fetch, "west-in", "10.1.0.10", 100)) for _ in range(3))
        for l in lines:
            sh(f"tc qdisc replace dev {l} root netem limit 10000 delay 30ms loss 1%", NET)
        # A transfer that loses nothing in its first second is fast without help
        # too, which happened once. So three of them count together.
        return small, sum(float(python(fetch, "west-in", "10.1.0.10", size)) for _ in range(3)) / 3
    try:
        plain = measure()
        for l in lines:
            sh(f"tc qdisc del dev {l} root", NET)
        with Accelerated():
            fast = measure()
    finally:
        for l in lines:
            sh(f"tc qdisc del dev {l} root", NET, check=False)
    print(f"  100 bytes over a line of 400 ms: {plain[0] * 1000:.0f} ms, accelerated {fast[0] * 1000:.0f} ms")
    print(f"  {size / 1e6:.0f} MB with 60 ms and 1% loss: {size * 8e-6 / plain[1]:.1f} Mbit/s, accelerated {size * 8e-6 / fast[1]:.1f} Mbit/s")
    assert fast[0] < plain[0] - 0.2 and fast[1] < plain[1] / 2


@explained
def t_acceleration_moves():
    "accelerated connections go on when their line fails, also those that a policy route sent there"
    west = fw["west"]
    def route(c): steer(c, {"name": "calls", "from": "inside", "services": ["calls"], "wayOut": {"lines": ["fiber", "lte"]}})
    west.commit(route)
    with Accelerated() as a:
        n = a.totals()["west"]
        streams = [Stream("west-in", "10.1.0.10", 7000), Stream("west-in", "10.1.0.10", 5060), Stream("hq-in", "10.2.0.10", 7000)]
        assert a.totals()["west"] == n + 3
        cut("west-fiber")
        try:
            wait(lambda: west.line("fiber")["state"] == "down", "the line to count as down", 20)
            wait(lambda: all(s.going() for s in streams), "the connections on the other line", 40)
        finally:
            cut("west-fiber", False)
        wait(lambda: west.line("fiber")["state"] == "up", "the line", 20)
        assert all(s.going() for s in streams)
        print("  longest pauses:", [max(s.gaps()) for s in streams])
        for s in streams:
            s.stop()
    west.commit(lambda c: steer(c))


def stop():
    for f in fw.values():
        if f.networkd and f.networkd.poll() is None:
            f.networkd.terminate(); f.networkd.wait()
    for n in NS:
        subprocess.run(["ip", "netns", "del", n], capture_output=True)


tests = (t_sites, t_acceleration, t_acceleration_speed, t_acceleration_moves, t_line_down, t_quality, t_steering, t_share, t_mobile_line, t_through_hub)
