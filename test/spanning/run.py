#!/usr/bin/env python3
"""Makes real loops around a bridge with kvguard-stp and checks that nothing goes round.

It is apart from test/e2e, because the kernel asks /sbin/bridge-stp only in the first network
namespace of a machine. Needs root, and a machine where nothing else has a spanning tree.
    go build -o build/ ./cmd/kvguard-stp && packaging/build-mstpd.sh build/mstpd
    sudo test/spanning/run.py [names of tests; some need the one before]
"""
import json, os, re, shutil, signal, socket, subprocess, sys, tempfile, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
RUN = "/run/kvguard-stp"
HELPER = "/sbin/bridge-stp"
UNIT = "kvguard-stp-test.service"
# Not below /home, which the service cannot see.
DIR = tempfile.mkdtemp(prefix="kvguard-stp-", dir="/opt")
plan = DIR + "/plan.json"
log = open(DIR + "/log", "w+")
systemd = os.path.exists("/run/systemd/system")  # then with the limits of the real unit
service = None


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise AssertionError(f"{cmd}: {r.stderr.strip()}")
    return r.stdout


def wait(f, what, seconds=12):
    end = time.time() + seconds
    while time.time() < end:
        if f():
            return
        time.sleep(0.1)
    raise AssertionError(f"waited {seconds} s for {what}\n{json.dumps(status(), indent=1)}")


def status():
    try:
        return {b["bridge"]: b for b in json.load(open(RUN + "/status.json"))}
    except (OSError, ValueError):
        return {}


def port(name, bridge="fw0"):
    return next((p for p in status().get(bridge, {}).get("ports", []) if p["name"] == name), {})


def states(*names, bridge="fw0"):
    return [port(n, bridge).get("state") for n in names]


def kernel_states(*names):
    return [int(open(f"/sys/class/net/{n}/brport/state").read()) for n in names]


def write(*bridges):
    with open(plan, "w") as f:
        json.dump(bridges, f)
    if service and systemd:
        sh(f"systemctl reload {UNIT}")
    elif service:
        service.send_signal(signal.SIGHUP)


def bridge(name="fw0", protocol="rstp", priority=61440, **ports):
    return {"name": name, "protocol": protocol, "priority": priority, "ports": [{"name": n, **p} for n, p in ports.items()]}


def start():
    global service
    if systemd:
        service = True
        sh(f"systemctl reset-failed {UNIT}", check=False)
        return sh(f"systemctl start {UNIT}")
    service = subprocess.Popen(["setpriv", "--no-new-privs", "--bounding-set=-all,+net_admin,+net_raw", DIR + "/kvguard-stp", plan], stdout=log, stderr=log, start_new_session=True,
                               env={**os.environ, "KVGUARD_STP_PROGRAMS": DIR, "KVGUARD_STP_SHUT": "6s"})


def stop():
    global service
    if systemd:
        sh(f"systemctl stop {UNIT}")
        assert sh(f"systemctl is-failed {UNIT}", check=False).strip() != "failed"
    else:
        service.terminate()
        assert service.wait(10) == 0
    service = None


def said():
    if systemd:
        return sh(f"journalctl -u {UNIT} -o short-precise --no-hostname -n 60", check=False)
    log.seek(0)
    return log.read()[-4000:]


def kernel_says():
    """What the kernel knows, for a test that failed."""
    return sh("ip -d -s link show fw0; for n in f1 f2 f3; do ip -d -s link show $n; done; cat /proc/net/softnet_stat; uptime", check=False)


def clean():
    sh("for n in fw0 sw0 f1 f2 f3; do ip link del $n; done; ip netns del net", check=False)


def network(cables=2, stp="", peer="net"):
    """fw0 with the ports f1 and f2, which lead to the bridge sw0 in a network namespace, or in this one."""
    clean()
    sh("ip netns add net; ip link add fw0 type bridge; ip addr add 10.9.9.1/24 dev fw0; ip link set fw0 up")
    there = "-n net" if peer == "net" else ""
    sh(f"ip {there} link add sw0 type bridge {stp}; ip {there} link set sw0 up")
    for n in range(1, cables + 1):
        sh(f"ip link add f{n} type veth peer name s{n}; ip link set f{n} master fw0 up")
        if there:
            sh(f"ip link set s{n} netns net")
        sh(f"ip {there} link set s{n} master sw0 up")
    if there:
        sh("ip -n net addr add 10.9.9.2/24 dev sw0")


def packets(name="f1"):
    return sum(int(open(f"/sys/class/net/{name}/statistics/{d}_packets").read()) for d in ("rx", "tx"))


def storm():
    """Sends one broadcast and counts what comes by in a second."""
    sh("ping -c1 -W1 -b 10.9.9.255", check=False)
    sh("ping -c1 -W1 10.9.9.99", check=False)
    before = packets()
    time.sleep(1)
    return packets() - before


def ping(to="10.9.9.2"):
    return subprocess.run(["ping", "-c1", "-W1", to], capture_output=True).returncode == 0


def lost(action, seconds=8):
    """How many of the pings, 20 each second, get no answer around the action."""
    p = subprocess.Popen(["ping", "-i0.05", f"-w{seconds}", "10.9.9.2"], stdout=subprocess.PIPE, text=True)
    time.sleep(1)
    action()
    out = p.communicate()[0]
    sent, got = re.search(r"(\d+) packets transmitted, (\d+) received", out).groups()
    return int(sent) - int(got)


def one_way(a="f1", b="f2"):
    return sorted(map(str, states(a, b))) == ["discarding", "forwarding"]


def t_unmanaged_switch():
    """Two cables to a switch without a spanning tree."""
    write(bridge(f1={}, f2={}))
    network()
    start()
    wait(one_way, "one port to forward and one to keep the loop open")
    assert port("f2")["role"] == "backup", port("f2")
    assert status()["fw0"]["root"]
    wait(ping, "the network behind the switch")
    n = storm()
    assert n < 50, f"{n} packets in a second after two broadcasts"
    return f"{n} packets per second after two broadcasts"


def t_restart():
    """A live update restarts the service, and no traffic stops. mstpd itself goes on."""
    def daemon():
        return sh("pgrep -x mstpd").split()
    before = daemon()
    def again():
        stop()
        time.sleep(1)
        start()
    n = lost(again)
    assert n == 0, f"{n} pings lost"
    wait(one_way, "the loop to stay open")
    assert daemon() == before and len(before) == 1, f"mstpd {before}, then {daemon()}"
    return "0 pings lost"


def t_crash():
    """Without mstpd the ports stay as they are, and a new one starts by itself."""
    before = sh("pgrep -x mstpd")
    def crash():
        sh("pkill -KILL -x mstpd")
        if not systemd:
            service.wait(5)
            start()
    n = lost(crash, 12)
    wait(lambda: sh("pgrep -x mstpd", check=False) not in ("", before), "a new mstpd")
    wait(one_way, "the loop to be open again")
    assert storm() < 50 and ping()
    assert n < 160, f"{n} pings lost"  # the ports start from nothing, and the switch says nothing
    return f"{n / 20:.1f} s without traffic"


def t_off():
    """Without a spanning tree in the configuration, the bridge is as before."""
    sh("ip link set f2 down")
    os.remove(plan)
    stop()
    assert open("/sys/class/net/fw0/bridge/stp_state").read().strip() == "0"
    assert not os.listdir(RUN + "/bridges")
    wait(ping, "traffic without a spanning tree", 3)


def t_managed_switch(protocol="rstp"):
    """Two cables to a switch that should be the root, and one of them fails."""
    network(peer="here")
    sh("ip link add name f3 type veth peer name s3; ip link set s3 netns net; ip link set f3 master sw0 up; ip -n net addr add 10.9.9.2/24 dev s3; ip -n net link set s3 up")
    write(bridge(f1={}, f2={}), bridge("sw0", protocol, 4096, s1={}, s2={}, f3={"edge": True}))
    began = time.time()
    start()
    wait(lambda: 4 in kernel_states("f1", "f2"), "the loop to be closed")
    closed = time.time() - began
    wait(lambda: [port(x).get("role") for x in ("f1", "f2")] == ["root", "alternate"], "a root port and a spare one")
    settled = time.time() - began
    s = status()["fw0"]
    assert not s["root"] and s["rootId"].startswith("4096/") and s["rootPort"] == "f1", s
    assert port("f1")["neighbor"] == "rstp", port("f1")
    wait(ping, "the network behind the switch")
    assert storm() < 50
    n = lost(lambda: sh("ip link set s1 down"), 4)
    assert states("f2") == ["forwarding"] and n < 10, f"{n} pings lost, {states('f2')}"
    back = lost(lambda: sh("ip link set s1 up"), 5)
    wait(lambda: port("f1").get("role") == "root", "the first cable to be in use again")
    assert back < 10, f"{back} pings lost when the cable came back"
    return f"loop closed {closed:.1f} s after the start, root known after {settled:.1f} s, {n * 50} ms without traffic when a cable fails, {back * 50} ms when it is back"


def t_mstp():
    """The same with a switch that runs MSTP."""
    try:
        write(bridge())
        stop()
        return t_managed_switch("mstp")
    finally:
        stop()


def t_old_switch():
    """A switch with the STP of 1998."""
    write(bridge(f1={}, f2={}))
    network(stp="stp_state 1 priority 4096 forward_delay 400 hello_time 100 max_age 600")
    start()
    wait(lambda: port("f1").get("role") == "root" and port("f1").get("state") == "forwarding" and port("f2").get("state") == "discarding", "the tree with the old switch", 40)
    wait(lambda: port("f1").get("neighbor") == "stp", "the port to speak the old protocol")
    wait(ping, "the network behind the switch", 20)
    assert storm() < 50


def t_root_guard():
    """A switch behind a port with root guard wants to be the root."""
    write(bridge(f1={"noRoot": True}, f2={"noRoot": True}))
    wait(lambda: status()["fw0"]["root"] and states("f1", "f2") == ["discarding", "discarding"], "both ports to stop forwarding", 15)
    write(bridge(f1={}, f2={"noRoot": True}))
    wait(lambda: port("f1").get("role") == "root", "the port without root guard to lead to the root")


def t_bpdu_guard():
    """Somebody connects a switch where only devices belong."""
    write(bridge(f1={"edge": True, "guard": True}, f2={"off": True}))
    wait(lambda: states("f1") == ["guarded"], "the port to be shut down")
    assert "UP" not in sh("ip -br link show f1").split("<")[1].split(",") and port("f1")["until"]
    sh("ip -n net link set sw0 type bridge stp_state 0")
    wait(lambda: states("f1") == ["forwarding"], "the port to work again once the switch is gone", 20)
    wait(ping, "the device", 5)


def t_container():
    """A container joins the bridge, and then sends a BPDU."""
    sh("ip link add f3 type veth peer name s3; ip link set s3 netns net; ip link set f3 master fw0 up; ip -n net link set s3 up")
    wait(lambda: port("f3").get("edge") and states("f3") == ["forwarding"], "the port of the container", 8)
    code = ("import socket; s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(('s3', 0)); "
            "s.send(bytes.fromhex('0180c2000000' '020000000001' '0026' '424203' '0000' '00' '00' '00' '0000020000000001' '00000000' '0000020000000001' '8001' '0000' '1400' '0200' '0f00') + bytes(8))")
    sh(f'ip netns exec net python3 -c "{code}"')
    wait(lambda: states("f3") == ["guarded"], "a container that wants to be the root to be cut off")
    assert states("f1") == ["forwarding"], "another port is down too"


def t_other_vlans():
    """BPDUs of PVST+ for other VLANs pass, so the switches around see each other."""
    write(bridge(f1={}, f2={}))
    sh("ip link set f3 down; ip link set f2 up")
    time.sleep(4)
    forwarding = [n for n in ("f1", "f2") if port(n)["state"] == "forwarding"]
    assert len(forwarding) == 1, states("f1", "f2")
    sh("ip link del f3; ip link add f3 type veth peer name s3; ip link set s3 netns net; ip link set f3 master fw0 up; ip -n net link set s3 up")
    wait(lambda: states("f3") == ["forwarding"], "another port")
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((forwarding[0], 0))
    s.settimeout(3)
    frame = bytes.fromhex("01000ccccccd" "020000000002" "8100000a" "0032" "aaaa0300000c010b") + bytes(42)
    sh(f"ip netns exec net python3 -c \"import socket; s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(('s3', 0)); s.send(bytes.fromhex('{frame.hex()}'))\"")
    end = time.time() + 3
    while time.time() < end:
        if s.recv(2000).startswith(bytes.fromhex("01000ccccccd")):
            return
    raise AssertionError("it did not pass")


def t_kernel():
    """Where the kernel does not hand over, its own protocol keeps the loop open."""
    stop()
    os.chmod(HELPER, 0o600)
    network()
    write(bridge(f1={}, f2={}))
    # Enough packets go round to drown the BPDUs. That has to end too.
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(("fw0", 0))
    for _ in range(5000):
        s.send(b"\xff" * 6 + b"\x02" + bytes(5) + b"\x88\xb5" + bytes(1000))
    assert storm() > 1000, "no storm without a spanning tree"
    began = time.time()
    start()
    wait(lambda: "error" in status().get("fw0", {}), "the service")
    known = time.time() - began
    assert storm() < 50, "the loop was not closed at once"
    wait(one_way, "STP of the kernel", 20)
    settled = time.time() - began
    assert storm() < 50
    os.chmod(HELPER, 0o700)
    return f"the service knows after {known:.1f} s, one port forwards after {settled:.1f} s"


def t_older():
    """A cluster had STP of the kernel before this service. The update to it stops no traffic."""
    stop()
    shutil.rmtree(RUN + "/bridges")  # no service was there
    network(stp="stp_state 1")
    sh("ip link set fw0 type bridge stp_state 1 forward_delay 400 hello_time 100 max_age 600")
    wait(ping, "STP of the kernel", 40)
    n = lost(start)
    assert n == 0, f"{n} pings lost"
    assert "until the firewall restarts" in status()["fw0"]["error"], status()


def t_last():
    """Nothing is left when no bridge has a spanning tree any more."""
    network()
    write(bridge(f1={}, f2={}))
    wait(lambda: "forwarding" in states("f1", "f2") and sh("cat /sys/class/net/fw0/bridge/stp_state").strip() == "2", "RSTP")
    os.remove(plan)
    stop()
    wait(lambda: not sh("pgrep -x mstpd", check=False), "the end of mstpd", 5)
    assert sh("cat /sys/class/net/fw0/bridge/stp_state").strip() == "0"


tests = [f for n, f in list(globals().items()) if n.startswith("t_") and (len(sys.argv) == 1 or n[2:] in sys.argv)]
if os.path.exists(HELPER) and open(HELPER).read() != open(ROOT + "/packaging/files/bridge-stp").read():
    sys.exit(HELPER + " belongs to something else")
shutil.copy(ROOT + "/packaging/files/bridge-stp", HELPER)
for f in ("kvguard-stp", "mstpd/mstpd", "mstpd/mstpctl"):
    shutil.copy(f"{ROOT}/build/{f}", DIR)
if systemd:
    unit = open(ROOT + "/packaging/units/kvguard-stp.service").read()
    unit = unit.replace("/usr/lib/kvguard/", DIR + "/").replace("/etc/kvguard/generated/spanning-tree.json", plan)
    with open("/run/systemd/system/" + UNIT, "w") as f:
        f.write(unit.replace("[Service]\n", f"[Service]\nEnvironment=KVGUARD_STP_PROGRAMS={DIR} KVGUARD_STP_SHUT=6s\n"))
    sh("systemctl daemon-reload")
failed = False
try:
    for t in tests:
        began = time.time()
        try:
            result = t()
        except AssertionError as e:
            failed = True
            line = e.__traceback__.tb_next.tb_lineno
            print(f"FAIL {t.__name__[2:]}, line {line}: {e} {states('f1', 'f2')}\n{said()}\n{kernel_says()}")
            break
        print(f"ok {t.__name__[2:]} ({time.time() - began:.0f} s){': ' + result if result else ''}", flush=True)
finally:
    if systemd:
        sh(f"systemctl stop {UNIT}; rm /run/systemd/system/{UNIT}; systemctl daemon-reload", check=False)
    elif service and service.poll() is None:
        os.killpg(service.pid, signal.SIGKILL)
    sh(f"kill -KILL $(cat {RUN}/daemon.pid)", check=False)
    clean()
    shutil.rmtree(RUN, ignore_errors=True)
    shutil.rmtree(DIR)
    os.remove(HELPER)
sys.exit(failed)
