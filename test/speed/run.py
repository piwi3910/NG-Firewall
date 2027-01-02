#!/usr/bin/env python3
"""Measures how fast the firewall passes traffic, and how long a packet takes.

The firewall runs in a virtual machine with the kernel of Debian 13 and two
network cards. Who sends and who receives is outside of it. A card hands over
packets of 1500 bytes, as one on a cable does, and has one receive queue unless
--queues says more. Everything shares one computer, so the numbers are for
comparing the settings with each other, not for what a real machine reaches.

Needs root, /dev/kvm, a kernel in /lib/modules, and build/kvguardd.
"""
import argparse, glob, json, os, shutil, socket, statistics, subprocess, sys, tempfile, time

ap = argparse.ArgumentParser()
ap.add_argument("--cpus", type=int, default=3)
ap.add_argument("--queues", type=int, default=1)
ap.add_argument("--seconds", type=int, default=4)
ap.add_argument("--rounds", type=int, default=3, help="the middle of so many measurements counts")
ap.add_argument("--only", default="", help="names of what to measure")
args = ap.parse_args()
here = os.path.dirname(os.path.abspath(__file__))
top = os.path.dirname(os.path.dirname(here))
os.makedirs(f"{top}/build", exist_ok=True)
tmp = tempfile.mkdtemp(prefix="speed.", dir=f"{top}/build")
procs = []


def sh(cmd, ns=None, check=True, timeout=120):
    r = subprocess.run((f"ip netns exec {ns} " if ns else "") + cmd, shell=True, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stdout[-2000:]}{r.stderr[-2000:]}")
    return r.stdout


def spawn(cmd, ns=None, name="helper"):
    log = open(f"{tmp}/{name}.log", "ab")
    p = subprocess.Popen((["ip", "netns", "exec", ns] if ns else []) + cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    procs.append(p)
    return p


def wait(cond, what, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        if got := cond():
            return got
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for " + what)


class Firewall:
    """The virtual machine."""

    def __init__(self):
        kernel = os.path.basename(sorted(glob.glob("/lib/modules/*[0-9]*"))[-1])
        control = f"{tmp}/control"
        cards = ""
        for n, tap in enumerate(("tlan", "twan"), 1):
            sh(f"ip tuntap add {tap} mode tap {'multi_queue' if args.queues > 1 else ''}")
            many = f",queues={args.queues}" if args.queues > 1 else ""
            mq = f",mq=on,vectors={2 * args.queues + 2}" if args.queues > 1 else ""
            # Nothing arrives already joined, because no cable does that.
            cards += (f" -netdev tap,id={tap},ifname={tap},script=no,downscript=no,vhost=on{many}"
                      f" -device virtio-net-pci,netdev={tap},mac=52:54:00:00:00:0{n},guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,guest_uso4=off,guest_uso6=off,host_uso=off{mq}")
        opts = f"-device virtio-serial-pci,id=ours -chardev socket,path={control},server=on,wait=off,id=control -device virtserialport,bus=ours.0,chardev=control,name=control{cards}"
        inside = f"{tmp}/inside"
        mods = "nf_flow_table nf_flow_table_inet nft_flow_offload nf_conntrack nft_ct nft_nat nft_masq nft_redir nft_fib_inet nft_reject_inet nft_limit nft_log nfnetlink_log nft_queue nft_hash nfnetlink_queue nf_conntrack_netlink nft_tproxy nft_socket ppp_generic pppoe 8021q sch_cake sch_fq_codel ifb act_mirred act_ctinfo act_skbedit cls_matchall cls_fw wireguard"
        open(inside, "w").write(f"""#!/bin/bash
mount -t tmpfs tmpfs /run; mount -t tmpfs tmpfs /tmp; mkdir -p /run/netns
for m in {mods}; do modprobe $m 2>/dev/null || echo "no module $m"; done
[ -e /dev/ppp ] || mknod /dev/ppp c 108 0
cp -a /etc/ppp /tmp/ppp && mount --bind /tmp/ppp /etc/ppp
exec python3 -u {here}/inside.py {top}/build/kvguardd {tmp} >{tmp}/inside.log 2>&1
""")
        os.chmod(inside, 0o755)
        vng = f"vng -r {kernel} --cpus {args.cpus} --memory 3G --user root --rw --qemu-opts='{opts}' --exec '{inside}'"
        spawn(["script", "-qec", vng, "/dev/null"], name="machine")
        wait(lambda: os.path.exists(control), "the virtual machine", 60)
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(control)
        self.sock.settimeout(240)
        self.file = self.sock.makefile("rb")
        assert json.loads(self.file.readline()) == "ready"
        # The machine keeps its cards when these move.
        for ns, tap, address in (("lan", "tlan", "192.168.1.10/24"), ("wan", "twan", "203.0.113.1/24")):
            sh(f"ip netns del {ns}", check=False)
            sh(f"ip netns add {ns}; ip link set {tap} netns {ns}")
            sh(f"ip link set lo up", ns); sh(f"ip addr add {address} dev {tap}", ns); sh(f"ip link set {tap} up txqueuelen 5000", ns)
        sh("ip route add default via 192.168.1.1", "lan")

    def do(self, code):
        """Runs code in the machine and returns what it leaves in answer."""
        self.sock.sendall(json.dumps(code).encode() + b"\n")
        r = json.loads(self.file.readline())
        if "error" in r:
            raise RuntimeError(r["error"])
        return r["ok"]


def iperf(streams, target, back=False, seconds=None):
    wait(lambda: ":5201" not in sh("ss -Hltn", "wan"), "the last iperf3")
    spawn(["iperf3", "-s", "-1"], "wan", "iperf")
    wait(lambda: ":5201" in sh("ss -Hltn", "wan"), "iperf3")
    r = json.loads(sh(f"iperf3 -c {target} -t {seconds or args.seconds} -O 1 -P {streams} -J {'-R' if back else ''}", "lan"))
    return r["end"]["sum_received"]["bits_per_second"] / 1e9


def load(what, ns="lan"):
    return sh(f"{top}/build/load {what}", ns)


def packets(target, flows=64, size=18):
    """Million packets that arrive each second, of 60 bytes if nothing else is said."""
    count = lambda: int(sh("cat /sys/class/net/twan/statistics/rx_packets", "wan"))
    p = spawn([f"{top}/build/load", "send", target, "9", str(args.seconds + 1), str(flows), str(size)], "lan", "send")
    time.sleep(1.5)
    a, t = count(), time.time()
    time.sleep(args.seconds - 1)
    n = (count() - a) / (time.time() - t) / 1e6
    if p.wait():
        raise RuntimeError("the sender of packets failed")
    return n


def middle(f):
    return statistics.median(f() for _ in range(args.rounds))


def measure(what, target="203.0.113.1"):
    fw.do("api('DELETE', '/status/connections')")
    idle = json.loads(load(f"ping {target} 7 3"))
    row = [what] + [f"{middle(lambda: iperf(*x)):.2f}" for x in ((1, target), (8, target), (8, target, True))]
    row.append(f"{middle(lambda: packets(target)):.2f}")
    row.append(f"{middle(lambda: packets(target, 1, 1400)) * 1428 * 8 / 1000:.2f}")
    b = spawn(["sh", "-c", "iperf3 -s -1 -p 5202"], "wan")
    wait(lambda: ":5202" in sh("ss -Hltn", "wan"), "iperf3")
    c = spawn(["iperf3", "-c", target, "-p", "5202", "-t", "6", "-P", "8"], "lan")
    time.sleep(1)
    busy = json.loads(load(f"ping {target} 7 4"))
    c.wait(); b.wait()
    for r in (idle, busy):
        row += [f"{r['p50']:.0f}", f"{r['p99']:.0f}"]
    row[-1] += f" ({busy['lost']}% lost)" if busy["lost"] else ""
    print("| " + " | ".join(row) + " |", flush=True)


def head(title):
    print(f"\n{title}\n\n| | 1 TCP connection, Gbit/s | 8 out | 8 in | Small packets, million/s | 1 UDP flow, Gbit/s | Latency idle, µs | 99% below | Latency under load, µs | 99% below |\n|" + " --- |" * 10, flush=True)


def spread(ports, on):
    fw.do(f"""
import glob
every = (1 << os.cpu_count()) - 1
for p in {ports!r}:
    for q in glob.glob(f'/sys/class/net/{{p}}/queues/rx-*/rps_cpus'):
        open(q, 'w').write('%x' % (every if {on} else 0))""")


def ethtool(what):
    for p in ("lan0", "wan0"):
        fw.do(f"sh('ethtool -K {p} {what}')")


def pppoe():
    """Puts PPPoE on the cable outside, or says why that does not work."""
    if subprocess.run("modprobe pppoe; test -e /proc/net/pppoe", shell=True, capture_output=True).returncode:
        return "this computer has no PPPoE"
    if not os.path.exists("/dev/ppp"):
        sh("mknod /dev/ppp c 108 0")
    os.makedirs("/etc/ppp", exist_ok=True)
    for f in ("chap-secrets",):
        open("/etc/ppp/" + f, "a").write('"me" * "secret" *\n')
    open(f"{tmp}/options", "w").write(f"require-chap\nlcp-echo-interval 10\nlcp-echo-failure 3\nnodefaultroute\ndebug\nlogfile {tmp}/pppd-server.log\n")
    # pppoe-server asks for a plugin by the name that it had before ppp 2.5.
    for f in glob.glob("/usr/lib/**/pppd/*/pppoe.so", recursive=True):
        if not os.path.exists(f"{os.path.dirname(f)}/rp-pppoe.so"):
            os.symlink("pppoe.so", f"{os.path.dirname(f)}/rp-pppoe.so")
    # It also starts pppd without a place for its complaints.
    shutil.copy("/usr/sbin/pppd", f"{tmp}/pppd")
    open(f"{tmp}/pppd.sh", "w").write(f'#!/bin/sh\necho "$@" >>{tmp}/pppd-start.log\nexec {tmp}/pppd "$@" >>{tmp}/pppd-start.log 2>&1\n')
    os.chmod(f"{tmp}/pppd.sh", 0o755)
    server = ["unshare", "-m", "sh", "-c", f'mount --bind {tmp}/pppd.sh /usr/sbin/pppd && exec "$@"', "sh"]
    spawn(server + ["pppoe-server", "-F", "-k", "-I", "twan", "-L", "100.64.0.1", "-R", "100.64.0.2", "-O", f"{tmp}/options"], "wan", "pppoe-server")
    fw.do("""
def dsl(c):
    c['interfaces'].append({'name': 'dsl', 'type': 'pppoe', 'parent': 'wan0', 'mode': 'none', 'username': 'me', 'password': 'secret'})
    next(z for z in c['zones'] if z['name'] == 'outside')['interfaces'].append('dsl')
commit(dsl)
import shutil
os.makedirs('/etc/ppp/peers', exist_ok=True)
open('/etc/ppp/chap-secrets', 'a').write('"me" * "secret" *\\n')
shutil.copy('/tmp/fw/root/etc/ppp/peers/kvguard-dsl', '/etc/ppp/peers/kvguard-dsl')
pppd = spawn(['pppd', 'call', 'kvguard-dsl', 'nodetach'], 'pppd')
wait(lambda: '100.64.0.1' in sh('ip addr show dsl', check=False), 'PPPoE')
""")
    return ""


def pairs(what, switch, target="203.0.113.1"):
    """Switches a setting off and on in turn, because the computer itself gets faster and slower."""
    got = {False: [], True: []}
    for n in range(12):
        on = n % 4 in (1, 2)
        switch(on)
        fw.do("api('DELETE', '/status/connections')")
        got[on].append((iperf(1, target, seconds=2), iperf(8, target, seconds=2), packets(target), packets(target, 1, 1400) * 1428 * 8 / 1000, json.loads(load(f"ping {target} 7 2"))["p50"]))
    switch(False)
    for on, rows in got.items():
        cells = [f"{statistics.median(x):.2f} ({min(x):.2f} to {max(x):.2f})" for x in zip(*rows)]
        print(f"| {what} {'on' if on else 'off'} | " + " | ".join(cells) + " |", flush=True)


only = [x for x in args.only.split(",") if x]
code = 0
try:
    fw = Firewall()
    spawn([f"{top}/build/load", "echo", "7"], "wan", "echo")
    spawn([f"{top}/build/load", "sink", "9"], "wan", "sink")
    print(f"Linux {fw.do('answer = os.uname().release')}, {args.cpus} processors, {args.queues} receive queue(s)")
    print(fw.do("answer = sh('ethtool -k lan0 | grep -E \"gro|segmentation|scatter\"; sysctl net.core.default_qdisc; tc qdisc show dev lan0')"))
    if not only or "plain" in only:
        head("Settings of Linux")
        measure("As before")
        spread(["lan0", "wan0"], True); measure("Packets spread over the processors (RPS)")
        ethtool("rx-udp-gro-forwarding on"); measure("RPS, and UDP joined (rx-udp-gro-forwarding)")
        spread(["lan0", "wan0"], False); measure("Only UDP joined")
        ethtool("rx-gro-list on"); measure("Also TCP joined as a list (rx-gro-list)")
        ethtool("rx-gro-list off"); ethtool("rx-udp-gro-forwarding off")
        for p in ("lan0", "wan0"):
            fw.do(f"open('/sys/class/net/{p}/threaded', 'w').write('1')")
        measure("Cards served by threads (threaded NAPI)")
        for p in ("lan0", "wan0"):
            fw.do(f"open('/sys/class/net/{p}/threaded', 'w').write('0')")
    if "pairs" in only:
        print("\nOff and on in turn, the middle of six (lowest to highest)\n\n| | 1 TCP connection, Gbit/s | 8 out | Small packets, million/s | 1 UDP flow, Gbit/s | Latency idle, µs |\n|" + " --- |" * 6, flush=True)
        pairs("RPS", lambda on: spread(["lan0", "wan0"], on))
        pairs("rx-udp-gro-forwarding", lambda on: ethtool(f"rx-udp-gro-forwarding {'on' if on else 'off'}"))
    if not only or "features" in only:
        head("What features cost")
        measure("Nothing but the fast path")
        fw.do("sh('nft flush chain inet kvguard fast_path')")
        measure("Without the fast path")
        fw.do("before = api('GET', '/config/running')\ndef undo(c): c.clear(); c.update(before)")
        fw.do("commit(lambda c: c.update(shaping=[{'interface': 'wan0', 'downloadMbit': 950, 'uploadMbit': 950}]))\ntime.sleep(3)")
        measure("Shaping at 950 Mbit/s")
        fw.do("commit(undo)\ntime.sleep(3)")
    if not only or "jumbo" in only:
        head("Packets of 9000 bytes")
        measure("1500")
        sh("ip link set tlan mtu 9000", "lan"); sh("ip link set twan mtu 9000", "wan")
        fw.do("sh('ip link set lan0 mtu 9000; ip link set wan0 mtu 9000')")
        measure("9000")
        sh("ip link set tlan mtu 1500", "lan"); sh("ip link set twan mtu 1500", "wan")
        fw.do("sh('ip link set lan0 mtu 1500; ip link set wan0 mtu 1500')")
    if not only or "pppoe" in only:
        why = pppoe()
        if why:
            print("\nPPPoE not measured:", why)
        else:
            sh("ip route add 192.168.0.0/16 via 203.0.113.2", "wan", check=False)
            head("PPPoE")
            measure("As before", "100.64.0.1")
            spread(["lan0", "wan0"], True); measure("RPS", "100.64.0.1")
except BaseException as e:
    code = 1
    print("FAILED", type(e).__name__, e, flush=True)
    for f in sorted(glob.glob(f"{tmp}/*.log")):
        print(f"---- {f}\n" + "".join(open(f, errors="replace").readlines()[-30:]))
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
    sh("pkill -f qemu-system", check=False)
    time.sleep(1)
    for ns in ("lan", "wan"):
        sh(f"ip netns del {ns}", check=False)
    shutil.rmtree(tmp, ignore_errors=True)
sys.exit(code)
