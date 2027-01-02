"""Runs in the virtual machine of run.py. It starts kvguardd and then does what
comes over the virtual serial port: each line is Python, and so is each answer."""
import glob, http.client, json, os, socket, subprocess, sys, time, traceback

binary, tmp = sys.argv[1:3]
NAMES = {"52:54:00:00:00:01": "lan0", "52:54:00:00:00:02": "wan0"}


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stdout}{r.stderr}")
    return r.stdout


def spawn(cmd, name):
    log = open(f"{tmp}/{name}.log", "ab")
    return subprocess.Popen(cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL)


class Unix(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect("/tmp/fw/run/api.sock")


def api(method, path, body=None):
    c = Unix("kvguard")
    c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
    r = c.getresponse()
    data = r.read()
    if r.status not in (200, 204):
        raise RuntimeError(f"{method} {path}: {r.status} {data[:2000]}")
    return json.loads(data) if data else None


def commit(change):
    d = api("GET", "/config/draft")
    change(d["config"])
    d = api("PUT", "/config/draft", {"revision": d["revision"], "config": d["config"]})
    assert not d["problems"], d["problems"]
    api("POST", "/config/commit", {"revision": d["revision"]})


def wait(cond, what, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if got := cond():
                return got
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError("timed out waiting for " + what)


def generated(name):
    return open("/tmp/fw/root/etc/kvguard/generated/" + name).read()


for f in glob.glob("/sys/class/net/*/address"):
    name = NAMES.get(open(f).read().strip())
    if name:
        sh(f"ip link set {f.split('/')[4]} down; ip link set {f.split('/')[4]} name {name} && ip link set {name} up")
sh("ip addr add 192.168.1.1/24 dev lan0; ip addr add 203.0.113.2/24 dev wan0; ip route add default via 203.0.113.1")
sh("sysctl -qw net.ipv4.ip_forward=1 net.netfilter.nf_conntrack_acct=1 net.core.netdev_max_backlog=8192 net.ipv4.ip_early_demux=0 net.netfilter.nf_conntrack_max=262144")
os.makedirs("/tmp/fw", exist_ok=True)
spawn([binary, "-state", "/tmp/fw/state", "-run", "/tmp/fw/run", "-log", "/tmp/fw/log", "-root", "/tmp/fw/root", "-services=false", "-ports", "wan0,lan0"], "kvguardd")
wait(lambda: api("GET", "/status"), "kvguardd", 60)


def first(c):
    i = {x["name"]: x for x in c["interfaces"]}
    i["wan0"].update(mode="static", addresses=["203.0.113.2/24"])
    i["lan0"].update(addresses=["192.168.1.1/24"])
    c["routes"].append({"destination": "0.0.0.0/0", "gateway": "203.0.113.1"})


commit(first)
port = next("/dev/" + p.split("/")[4] for p in glob.glob("/sys/class/virtio-ports/*/name") if open(p).read().strip() == "control")
with open(port, "r+b", buffering=0) as f:
    f.write(b'"ready"\n')
    rest = b""
    while True:
        got = f.read(65536)
        if not got:
            time.sleep(0.05)
            continue
        rest += got
        while b"\n" in rest:
            line, rest = rest.split(b"\n", 1)
            out = {}
            try:
                code = json.loads(line)
                globals().pop("answer", None)
                exec(code, globals())
                out["ok"] = globals().get("answer")
            except Exception:
                out["error"] = traceback.format_exc()
            f.write(json.dumps(out).encode() + b"\n")
