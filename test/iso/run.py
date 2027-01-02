#!/usr/bin/env python3
"""Installs an ISO on a blank UEFI virtual machine without any network, starts
the result, and checks it from the inside network.

Needs root, qemu, UEFI firmware, xorriso, and nothing else on 192.168.1.0/24.
"""
import argparse, base64, datetime, http.client, json, os, platform, re, resource, shutil, signal, socket, ssl, subprocess, sys, tarfile, threading, time, zoneinfo

ap = argparse.ArgumentParser()
ap.add_argument("iso", nargs="?")
ap.add_argument("--work", default="build/iso-test")
ap.add_argument("--install-minutes", type=int, default=30)
ap.add_argument("--updates", help="directory with the files of updates.sh")
ap.add_argument("--mirror", action="store_true", help="only install on two drives, and start from either")
ap.add_argument("--upgrade", help="only install the ISO, of an earlier version, and update it with this file")
ap.add_argument("--installed", help="directory that keeps the disk after the installation, or has it from before, which saves the installation")
ap.add_argument("--between", help="an update that --upgrade installs first, so that it starts from that version")
ap.add_argument("--patches", help="directory with the files of updates.sh, of which --upgrade takes those that need no restart")
ap.add_argument("--modules", help="directory with updates of modules, which --upgrade installs while the modules run")
ap.add_argument("--trust", help="file with a public key that the firewall takes updates from, for builds without the real one")
ap.add_argument("--drives", action="store_true", help="only install, and then move to two drives")
ap.add_argument("--quiet-minutes", type=int, default=5)
args = ap.parse_args()
arm = platform.machine() == "aarch64"
tty = "ttyAMA0" if arm else "ttyS0"
PASSWORD, ADMIN = "install-test-root", "install-test-admin"
os.makedirs(args.work, exist_ok=True)
W = lambda n: os.path.join(args.work, n)


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check)


def qemu(*extra, wan=True, drives=("disk.qcow2",)):
    kvm = os.access("/dev/kvm", os.W_OK)
    print("kvm" if kvm else "no kvm, this is slow", flush=True)
    code, vars_ = ("/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd") if arm else \
                  ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd")
    if qemu.secure:
        # The firmware trusts only what Microsoft signed.
        code, vars_ = code.replace(".fd", ".ms.fd"), vars_.replace(".fd", ".ms.fd")
        extra = ("-global", "driver=cfi.pflash01,property=secure,value=on", *extra)
    if not os.path.exists(W("vars.fd")):
        shutil.copy(vars_, W("vars.fd"))
    cmd = ["qemu-system-aarch64" if arm else "qemu-system-x86_64", "-machine", "virt" if arm else "q35,smm=on",
           "-cpu", "host" if kvm else "max", "-smp", str(os.cpu_count()), "-m", "3072", "-display", "none",
           "-drive", f"if=pflash,format=raw,readonly=on,file={code}", "-drive", f"if=pflash,format=raw,file={W('vars.fd')}",
           *(x for i, d in enumerate(drives) for x in ("-drive", f"file={W(d)},if=none,id=d{i}", "-device", f"virtio-blk-pci,drive=d{i},serial={d.split('.')[0]},addr={5 + i}")),
           "-netdev", "user,id=wan" + ("" if wan else ",restrict=on"), "-device", "virtio-net-pci,netdev=wan,addr=10",
           "-netdev", "tap,id=lan,ifname=kvguardlan,script=no,downscript=no", "-device", "virtio-net-pci,netdev=lan,addr=11",
           "-chardev", f"socket,id=ser,path={W('serial')},server=on,wait=off,logfile={W('serial.log')},logappend=on",
           "-serial", "chardev:ser", *extra]
    if kvm:
        cmd.append("-enable-kvm")
    # Its network needs a file for each connection of the firewall. Without one
    # left it refuses new connections.
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    qemu.vm = subprocess.Popen(cmd, preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (most, most)))
    return qemu.vm


qemu.secure = False


def log():
    b = open(W("serial.log"), "rb").read().decode(errors="replace")
    return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", b)


# Without hardware support for virtual machines, programs run many times slower.
SLOW = 1 if os.access("/dev/kvm", os.W_OK) else 6


def wait(what, f, seconds):
    end = time.time() + seconds * SLOW
    while time.time() < end:
        try:
            if r := f():
                return r
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(1)
    raise RuntimeError("timed out waiting for " + what)


port = 4443  # where the last answer came from


def web_port():
    """4443, or 443 in versions before 2027, which some updates start from or go back to."""
    global port
    for p in (port, 443 if port == 4443 else 4443):
        try:
            socket.create_connection(("192.168.1.1", p), 3).close()
        except OSError:
            continue
        port = p
        return p
    # A longer wait could last over a restart. The next system does not know the session.
    raise OSError("the web interface does not answer")


def api(method, path, body=None, token=None):
    global port
    try:
        return ask(web_port(), method, path, body, token)
    except RuntimeError as e:
        # Newer versions lead from 443 to their own port.
        if port != 443 or ": 308 " not in str(e):
            raise
        port = 4443
        return ask(port, method, path, body, token)


def ask(port, method, path, body, token):
    ctx = ssl._create_unverified_context()
    # A commit with several tunnels takes long on an emulated processor.
    c = http.client.HTTPSConnection("192.168.1.1", port, timeout=20 if SLOW == 1 else 180, context=ctx)
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    data = r.read()
    if r.status >= 300:
        raise RuntimeError(f"{method} {path}: {r.status} {data[:500]}")
    return json.loads(data) if data else None


class Console:
    last = None
    n = 0  # goes on for the next machine, which writes to the same log

    def __init__(self):
        Console.last = self
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(W("serial"))
        # The console stops when nobody reads what it sends. The log has it all.
        threading.Thread(target=self.drain, daemon=True).start()

    def drain(self):
        while self.s.recv(65536):
            pass

    def login(self, user="root", password=None):
        # The login screen is drawn again when its text changes, which loses
        # what was typed before.
        for _ in range(6):
            time.sleep(3)
            start = len(log())
            self.s.sendall(user.encode() + b"\n")
            try:
                wait("the password prompt", lambda: "assword:" in log()[start:], 15)
                break
            except RuntimeError:
                pass
        self.s.sendall((password or PASSWORD).encode() + b"\n")
        time.sleep(3)
        if user == "root":
            self.run("true", 20)

    def run(self, cmd, seconds=90):
        Console.n += 1
        mark = f"END{self.n}"
        # Written with '' so that the typed command does not match, only its output.
        self.s.sendall(f"echo BEGIN''{self.n}=; {cmd}; echo {mark[:3]}''{mark[3:]}=$?\n".encode())
        m = wait(cmd, lambda: re.search(mark + r"=(\d+)", log()), seconds)
        out = log()[:m.start()]
        return int(m[1]), out[out.rfind(f"BEGIN{self.n}=") + len(f"BEGIN{self.n}="):]


def change(token, f):
    d = api("GET", "/config/draft", token=token)
    f(d["config"])
    d = api("PUT", "/config/draft", {"revision": d["revision"], "config": d["config"]}, token)
    assert not d["problems"], d["problems"]
    start = time.time()
    api("POST", "/config/commit", {"revision": d["revision"], "confirmMinutes": 0}, token)
    return time.time() - start


def pings(address):
    return subprocess.run(["ping", "-c", "1", "-W", "2", address], capture_output=True).returncode == 0


def catalogue(con, token):
    """An app of the catalogue is downloaded, runs without special rights, keeps
    its data, and goes away. A container can wait for it."""
    app = api("POST", "/container-apps/ntfy/install", {"interface": "ctr0"}, token)
    address = app["address"]

    def late(c):
        c["containers"].append({"name": "late", "image": "ngfw.local/pause:2", "interface": "ctr0", "address": "192.168.50.99", "waitFor": address + ":80"})
    change(token, late)
    states = lambda: {c["name"]: c for c in api("GET", "/status/containers", token=token)}
    fetch = lambda path, *more: subprocess.run(["curl", "-s", "-m", "5", *more, f"http://{address}{path}"], capture_output=True, text=True).stdout
    start = time.time()
    try:
        wait("the app", lambda: '"healthy":true' in fetch("/v1/health"), 180)
        wait("the container that waits", lambda: states()["late"]["state"] == "running", 60)
    except RuntimeError:
        print(states())
        raise
    print(f"app downloaded and ready in {time.time() - start:.0f} seconds", flush=True)
    assert states()["ntfy"]["web"] == f"http://{address}", states()
    assert "kept" in fetch("/test", "-d", "kept")
    code, out = con.run("ls -ln /var/lib/kvguard-volumes/ntfy/var_cache_ntfy; ps -o uid= -C ntfy")
    print("files and user of the app:", out, flush=True)
    api("DELETE", "/installed-apps/ntfy", token=token)
    change(token, lambda c: c.update(containers=[x for x in c["containers"] if x["name"] != "late"]))
    wait("the end of the app", lambda: "ntfy" not in states() and not pings(address), 60)
    data = {d["name"]: d for d in api("GET", "/status/container-data", token=token)}
    assert data["ntfy"]["bytes"] > 0 and not data["ntfy"]["inUse"], data
    api("DELETE", "/status/container-data/ntfy", token=token)
    assert "ntfy" not in {d["name"] for d in api("GET", "/status/container-data", token=token)}


AI_GATEWAY = {"enabled": True, "from": ["inside"], "providers": [{"name": "test", "type": "other", "address": "http://192.168.1.2:8098/v1", "key": "real-key"}],
              "models": [{"name": "fast", "targets": ["test/small"]}], "profiles": [{"name": "everybody", "mask": ["emails"]}]}


def ai_service():
    """A service for the AI gateway. It answers with what it got."""
    return subprocess.Popen([sys.executable, "-c", """
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self): self.reply({"object": "list", "data": [{"id": "small"}]})
    def do_POST(self):
        ask = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        text = " ".join([ask["model"], self.headers["Authorization"], ask["messages"][0]["content"]])
        self.reply({"id": "1", "object": "chat.completion", "created": 1, "model": "small", "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}], "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}})
    def reply(self, x):
        b = json.dumps(x).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
http.server.ThreadingHTTPServer(("192.168.1.2", 8098), H).serve_forever()
"""])


def ask_ai():
    return subprocess.run(["curl", "-s", "-m", "10", "http://192.168.1.1:4000/v1/chat/completions", "-H", "Content-Type: application/json", "-d", '{"model":"fast","messages":[{"role":"user","content":"ann@example.com"}]}'], capture_output=True, text=True).stdout


def asking(token, f):
    """Commits f while three programs ask for names all the time. Nobody may notice."""
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06steady\x04home\x04arpa\x00\x00\x01\x00\x01"
    over, wrong, asked = threading.Event(), [], []
    def ask(tcp):
        while not over.is_set():
            began = time.time()
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as so:
                    so.settimeout(4 * SLOW)
                    so.connect(("192.168.1.1", 53))
                    so.send(len(query).to_bytes(2, "big") * tcp + query)
                    answer = so.recv(512)[2 * tcp:]
                    assert answer[3] & 15 == 0 and answer[6:8] == b"\0\1" and bytes([192, 168, 1, 65]) in answer, answer
                asked.append(time.time() - began)
            except (OSError, AssertionError) as e:
                wrong.append(f"{'TCP' if tcp else 'UDP'}: {e!r}")
            time.sleep(0.002)
    threads = [threading.Thread(target=ask, args=(tcp,)) for tcp in (False, False, True)]
    for t in threads:
        t.start()
    try:
        change(token, f)
    finally:
        over.set()
        for t in threads:
            t.join()
    print(f"{len(asked)} questions during a commit, the slowest answer took {max(asked) * 1000:.0f} ms", flush=True)
    assert not wrong, f"{len(wrong)} questions failed: {wrong[:3]}"
    return max(asked)


def names_stay(con, token):
    """DNS answers all the time while the configuration changes. This comes before DNS64,
    which takes the questions of this network."""
    change(token, lambda c: c["dns"].setdefault("hosts", []).append({"name": "steady", "address": "192.168.1.65"}))
    pid = lambda: con.run("systemctl show -P MainPID kvguard-dnsmasq")[1].split()[-1]
    before = pid()
    asking(token, lambda c: c["dhcp"][0].setdefault("reservations", []).append({"name": "printer", "mac": "00:11:22:33:44:66", "address": "192.168.1.66"}))
    asking(token, lambda c: c["dns"].setdefault("hosts", []).append({"name": "scanner", "address": "192.168.1.67"}))
    answer = subprocess.run(["dig", "+short", "+time=5", "@192.168.1.1", "scanner.home.arpa"], capture_output=True, text=True).stdout.strip()
    assert answer == "192.168.1.67", answer
    assert pid() == before, "a reservation or name restarted the DNS server"
    slowest = asking(token, lambda c: c["dns"]["hosts"].append({"name": "*.scan.example", "address": "192.168.1.68"}))
    assert pid() != before, "the DNS server did not restart, so this tests nothing"
    assert slowest > 0.1, "no question waited for the restart, so this tests nothing"


def modules(con, token):
    """Intrusion prevention, the DNS filter, the AI gateway and a container of the user start on
    demand, leave the network of the firewall alone, and go away completely."""
    state = lambda: {m["name"]: m for m in api("GET", "/status/modules", token=token)}
    assert {m["state"] for m in state().values()} == {"off"}, state()
    code, out = con.run("pgrep -f 'k3s|containerd'")
    assert code != 0, "something of Kubernetes runs while it is off: " + out
    _, before = con.run("nft list ruleset | grep -c '^table'; iptables-save 2>/dev/null | wc -l")

    def on(c):
        c["interfaces"].append({"name": "ctr0", "type": "bridge", "mode": "static", "addresses": ["192.168.50.1/24", "fd00:50::1/64"], "members": []})
        c["zones"].append({"name": "apps", "interfaces": ["ctr0"]})
        c["policies"].insert(0, {"name": "to-apps", "from": "inside", "to": "apps", "action": "allow", "ips": "block"})
        c["ips"] = {"enabled": True}
        c["dnsFilter"] = {"enabled": True, "lists": [{"name": "Test", "kind": "block", "url": "http://192.168.1.2:8099/list.txt"}]}
        c["aiGateway"] = AI_GATEWAY
        # Nothing answers there. Only whether Velero starts from our package counts.
        c["workloadBackup"] = {"password": "only for this test", "destinations": [{"name": "nas", "type": "smb", "server": "192.168.1.2", "share": "b", "username": "nas", "password": "only for this test"}]}
        c["system"]["identifyApps"] = True
        # An image that is on the firewall anyway, so this needs no download.
        c["containers"] = [{"name": "device", "image": "ngfw.local/pause:2", "interface": "ctr0", "address": "192.168.50.10", "hostPart": "::10", "volumes": ["/data"]}]
    os.makedirs(W("list"), exist_ok=True)
    with open(W("list/list.txt"), "w") as f:
        f.write("ads.example\n")
    lists = subprocess.Popen([sys.executable, "-m", "http.server", "8099", "-b", "192.168.1.2", "-d", W("list")], stderr=subprocess.DEVNULL)
    answers = ai_service()
    name = lambda n: subprocess.run(["dig", "+short", "+time=2", "+tries=1", "@192.168.1.1", n], capture_output=True, text=True).stdout.strip()
    took = change(token, on)
    print(f"commit took {took:.1f} seconds", flush=True)
    code, out = con.run("systemctl is-active kvguard-apps && cat /proc/net/netfilter/nfnetlink_queue")
    assert code == 0 and " 300 " in out, "the apps are not recognized: " + out
    sh("ip", "route", "replace", "192.168.50.0/24", "via", "192.168.1.1")
    start = time.time()
    try:
        # An emulated processor needs up to 45 minutes to compile the signatures.
        # Two are not asked for here: antivirus has its own test, virtual machines are a download.
        wait("the modules", lambda: {m["state"] for n, m in state().items() if n not in ("antivirus", "virtual-machines")} == {"running"}, 420 if SLOW == 1 else 900)
        print(f"modules ready in {time.time() - start:.0f} seconds", flush=True)
        wait("the container", lambda: pings("192.168.50.10"), 120)
        wait("its IPv6 address", lambda: con.run("ping -6 -c1 -W2 fd00:50::10")[0] == 0, 30)
        wait("a blocked name", lambda: name("ads.example") == "0.0.0.0", 120)
        assert api("GET", "/status/dns-filter", token=token)["filtering"]
        page = subprocess.run(["curl", "-sk", "-H", f"Authorization: Bearer {token}", "https://192.168.1.1:4443/dns-filter/"], capture_output=True, text=True).stdout
        assert "<title>" in page, page[:300]
        wait("an answer of the AI gateway", lambda: "small Bearer real-key [email 1]" in ask_ai(), 120)
        page = subprocess.run(["curl", "-sk", "-H", f"Authorization: Bearer {token}", "https://192.168.1.1:4443/ai-gateway/?embed=usage"], capture_output=True, text=True).stdout
        assert "<title>" in page, page[:300]
        wait("the signatures", lambda: api("GET", "/status/ips", token=token)["engines"][0]["signatures"] > 10000, 240)
        # So the next start does not prepare them again.
        wait("the signatures on the disk", lambda: con.run("ls /var/lib/kvguard-platform/signatures/*/*.hs >/dev/null && du -sh /var/lib/kvguard-platform/signatures")[0] == 0, 120)
    except RuntimeError:
        print(state(), api("GET", "/status/containers", token=token), api("GET", "/status/ips", token=token), api("GET", "/status/dns-filter", token=token), api("GET", "/status/ai-gateway", token=token), ask_ai()[:300])
        con.run("/usr/lib/kvguard/platform/kubectl --kubeconfig /var/lib/kvguard-platform/admin.yaml get pods -A; /usr/lib/kvguard/platform/kubectl --kubeconfig /var/lib/kvguard-platform/admin.yaml describe pods -A | tail -40")
        con.run("journalctl -u kvguard-platform -u kvguardd -n 40 --no-pager -o cat | cut -c1-300")
        raise
    _, after = con.run("nft list ruleset | grep -c '^table'; iptables-save 2>/dev/null | wc -l")
    assert before.split() == after.split(), f"Kubernetes changed the firewall rules: {before} {after}"
    code, out = con.run("lsmod | grep br_netfilter")
    assert code != 0, "traffic inside bridges goes through the rules: " + out
    code, out = con.run("ip -o link show master ctr0; ss -Hltn | grep -v -e 127.0.0 -e '\\[::1' -e 198.18.0.1")
    print("connected and listening:", out, flush=True)
    catalogue(con, token)
    code, out = con.run("grep -l large-packets.so /proc/[0-9]*/maps")
    assert code == 0 or "/maps" in out, "the engine gets packets in pieces: " + out
    time.sleep(60)
    for m in state().values():
        print(f"{m['name']}: {m.get('memoryBytes', 0) / 1e6:.0f} MB, {m.get('cpuPercent', 0):.1f} % of a processor", flush=True)
    # What stays in memory whatever happens, and files that can leave it.
    print(con.run("grep -E '^(anon|file) ' $(find /sys/fs/cgroup -path '*kvguard-platform.service/memory.stat')")[1], flush=True)

    def decrypt(c):
        c["policies"][0]["tls"] = "open"
        c["decryption"] = {"enabled": True}
    change(token, decrypt)
    try:
        wait("decryption", lambda: api("GET", "/status/decryption", token=token)["running"], 60)
    except RuntimeError:
        con.run("systemctl status kvguard-decrypt --no-pager; journalctl -u kvguard-decrypt -n 20 --no-pager -o cat")
        raise
    code, out = con.run("systemctl is-active kvguard-decrypt && ip rule | grep 'lookup 5310' && ip -6 rule | grep 'lookup 5310'")
    assert code == 0, out
    assert api("GET", "/decryption/authority")["name"].startswith(("Kuvryn Guard", "NG Firewall")), "the certificate needs a sign-in"
    assert pings("192.168.50.10"), "decryption stops other traffic"

    # The engine alone goes on filtering. Without it, names still work.
    lists.terminate()
    answers.terminate()
    con.run("systemctl stop kvguard-platform")
    assert name("ads.example") == "0.0.0.0", "the filter stops together with Kubernetes"
    con.run("pkill -9 nexora-engine")
    wait("answers without the filter", lambda: not api("GET", "/status/dns-filter", token=token)["filtering"], 20)
    assert name("ads.example") != "0.0.0.0" and name("dns-filter.ngfw.internal"), "no answers without the filter"
    assert pings("192.168.50.10"), "containers stop together with Kubernetes"
    con.run("systemctl start kvguard-platform")

    def off(c):
        c["containers"] = c["ips"] = c["decryption"] = c["dnsFilter"] = c["aiGateway"] = c["workloadBackup"] = None
        c["policies"][0].update(ips=None, tls=None)
        c["system"]["identifyApps"] = None
    # One process of a container does not stop when asked.
    code, out = con.run("systemd-run --collect --slice=kubepods.slice sh -c 'trap \"\" TERM; while :; do sleep 1; done # stubborn'")
    assert code == 0, out
    took = change(token, off)
    start = time.time()
    # The commit does not wait for Kubernetes to end.
    wait("the end of the modules", lambda: con.run("pgrep -af 'k3s|containerd|/pause|suricata|kvguard-decrypt|nexora|fastllm|kvguard-ai-gateway|postgres|velero|[s]tubborn'; systemctl is-active kvguard-containers")[1].split() == ["inactive"], 90)
    print(f"switching off: commit {took:.1f} seconds, all gone {time.time() - start:.0f} seconds later", flush=True)
    assert took < 5 * SLOW, "the commit waits for the modules to end"
    assert not pings("192.168.50.10")
    code, out = con.run("grep -E 'k3s|kvguard-platform' /proc/mounts; ip -o link show type veth")
    assert "k3s" not in out and "ctr-" not in out, out

    scanner(con, token, state)

    # Switch it on again, broken. That must not keep anybody from changing the
    # configuration. The checks after the restart use this too.
    code, out = con.run("chmod -x /usr/lib/kvguard/platform/k3s")
    assert code != 0, "programs can be changed"
    code, out = con.run("mount -o remount,rw,bind /usr && chmod -x /usr/lib/kvguard/platform/k3s; mount -o remount,ro,bind /usr")
    assert code == 0, out
    change(token, on_again)
    change(token, lambda c: c["zones"].append({"name": "after-fault"}))
    wait("the fault of Kubernetes", lambda: state()["platform"]["state"] == "fault", 120)


def scanner(con, token, state):
    """The malware scanner starts and scans. It has the machine for itself,
    because its signatures need much memory."""
    def on(c):
        c["antivirus"] = {"enabled": True}
        next(p for p in c["policies"] if p["action"] == "allow")["antivirus"] = "block"
    def off(c):
        c["antivirus"] = None
        for p in c["policies"]: p["antivirus"] = None
    kubectl = "/usr/lib/kvguard/platform/kubectl --kubeconfig /var/lib/kvguard-platform/admin.yaml -n ngfw-system "
    said = lambda container: con.run(kubectl + f"logs deploy/antivirus -c {container} --tail=60")[1]
    wait("the module to be off", lambda: state()["antivirus"]["state"] == "off", 60)
    # Notes when the internet is away, for the firewall and for this machine.
    line = """while :; do echo "$(date +%T)" "$(ip route show default | head -1)" $(for a in 1.1.1.1 104.17.196.15 140.82.121.4; do e=$(timeout 4 bash -c "</dev/tcp/$a/443" 2>&1) && echo $a yes || echo $a no "(${e##*: })"; done) $EXTRA; sleep 5; done"""
    con.run(f"systemd-run --collect --expand-environment=no --unit=line-test sh -c '{line.replace("$EXTRA", "")} >/run/line-test'")
    with open(W("line-test"), "w") as f:
        # The virtual machine has one socket here for each of its connections.
        beside = subprocess.Popen(["sh", "-c", line.replace("$EXTRA", f"sockets $(ls /proc/{qemu.vm.pid}/fd | wc -l)")], stdout=f, start_new_session=True)
    change(token, on)
    start = time.time()
    status = lambda: api("GET", "/status/antivirus", token=token)
    # The servers with the signatures refuse networks that ask too often, and
    # GitHub's machines share theirs. Then the scanner has to go on asking.
    # Nothing else is an excuse, such as a name that is not found.
    refused = lambda: re.search(r"no signatures yet", out := said("first-signatures")) and re.search(r"\b(403|429)\b|cool-down|rate limit", out)
    def network():
        """What the firewall has open to the internet, and why connections failed."""
        mine = subprocess.run(["sh", "-c", f"grep files /proc/{qemu.vm.pid}/limits; ls /proc/{qemu.vm.pid}/fd | wc -l; ss -Htunap | grep pid={qemu.vm.pid}, | awk '{{print $1, $2, $6}}' | sort | uniq -c | sort -rn | head -20"], capture_output=True, text=True).stdout
        return f"sockets of the virtual machine:\n{mine}connections of the firewall:\n" + con.run("conntrack -L 2>/dev/null | sed -E 's/^([a-z0-9]+).*( src=[^ ]+ dst=[^ ]+)( sport=[0-9]+)?( dport=[0-9]+)?.* src=.*/\\1\\2\\4/' | sort | uniq -c | sort -rn | head -20; cat /proc/net/snmp | grep -E '^(Tcp|Icmp|Udp):'; ss -s")[1]
    try:
        wait("the malware scanner", lambda: status()["ready"] or time.sleep(9) or refused(), 600)
        if not status()["ready"]:
            print("the malware scanner has no signatures, because their server refused:", said("first-signatures"), flush=True)
            assert state()["antivirus"]["state"] == "starting", state()
        else:
            s = status()
            print(f"malware scanner ready in {time.time() - start:.0f} seconds: {s}", flush=True)
            assert s["signatures"], s
            wait("the module", lambda: state()["antivirus"]["state"] == "running", 60)
            time.sleep(20)
            print(f"antivirus: {state()['antivirus'].get('memoryBytes', 0) / 1e6:.0f} MB", flush=True)
        assert con.run("systemctl is-active kvguard-decrypt")[0] == 0, "nothing gives files to the scanner"
        print(network(), flush=True)
    except (RuntimeError, AssertionError):
        print(network(), flush=True)
        print(state(), status(), said("first-signatures"), said("scanner"), flush=True)
        print(con.run(kubectl + "get pods; " + kubectl + "describe pods | tail -12")[1], flush=True)
        with open(W("line-test")) as f:
            print("internet of this machine:", f.read(), sep="\n", flush=True)
        print("internet of the firewall:", con.run("cat /run/line-test; ip rule; ip route get 1.1.1.1; free -m")[1], sep="\n", flush=True)
        # Whether the firewall finds names at all.
        print(con.run("cat /etc/resolv.conf; getent ahosts database.clamav.net; systemctl status kvguard-own-dns kvguard-unbound kvguard-dnsmasq --no-pager -n 5; timeout 5 openssl s_client -brief -connect 9.9.9.9:853 </dev/null 2>&1 | head -5")[1], flush=True)
        raise
    finally:
        os.killpg(beside.pid, signal.SIGTERM)
        con.run("systemctl stop line-test")
    change(token, off)
    wait("the end of the malware scanner", lambda: con.run("pgrep -af 'k3s|containerd|/pause|[c]lamd|[f]reshclam|[f]irst-signatures|kvguard-decrypt'; systemctl is-active kvguard-containers")[1].split() == ["inactive"], 90)


def acceleration(con, token):
    """The accelerator starts within the limits of its unit, and leaves nothing
    behind. Its work between sites is tested in test/e2e."""
    c = api("GET", "/config/running", token=token)
    outside = next(z for z in c["zones"] if z["name"] == "outside")["interfaces"][0]
    def lines(c):
        c["zones"].append({"name": "sites", "interfaces": []})
        c["sdwan"] = {"name": "here", "zone": "sites", "lines": [{"name": "line", "interface": outside, "number": 1, "targets": ["10.0.2.2"]}]}
    change(token, lines)
    key = api("GET", "/status/sdwan", token=token)["publicKey"]
    def on(c):
        c["sdwan"].update(acceleration={"enabled": True}, sites=[
            {"name": "here", "publicKey": key, "hub": 1, "networks": ["192.168.1.0/24"], "lines": [{"number": "1", "address": "192.0.2.1"}]},
            {"name": "there", "publicKey": base64.b64encode(os.urandom(32)).decode(), "networks": ["10.99.0.0/24"], "lines": [{"number": "1"}]}])
    change(token, on)
    status = lambda: api("GET", "/status/acceleration", token=token)
    try:
        wait("the accelerator", lambda: status()["running"], 60)
    except RuntimeError:
        con.run("systemctl status kvguard-accelerate --no-pager; journalctl -u kvguard-accelerate -n 20 --no-pager -o cat")
        raise
    assert status()["sites"] == [{"name": "there", "ready": False}], status()
    code, out = con.run("systemctl is-active kvguard-accelerate && ip rule | grep 'lookup 531[12]' && ip -o link show sdw0-fast && grep CapEff /proc/$(pidof kvguard-accelerate)/status && sysctl net.ipv4.ip_early_demux net.ipv4.tcp_autocorking && sysctl net.ipv4.tcp_available_congestion_control")
    print(out, flush=True)
    assert code == 0 and "CapEff:\t0000000000001000" in out and "early_demux = 0" in out and "autocorking = 0" in out and "bbr" in out, out
    def off(c):
        c["sdwan"] = None
        c["zones"] = [z for z in c["zones"] if z["name"] != "sites"]
    change(token, off)
    left = lambda: con.run("pidof kvguard-accelerate; ip rule | grep 'lookup 531[12]'; ip -o link show sdw0-fast 2>/dev/null; true")[1].strip()
    try:
        wait("its end", lambda: left() == "", 30)
    except RuntimeError:
        print("still there:", left(), flush=True)
        con.run("systemctl status kvguard-accelerate --no-pager; journalctl -u kvguard-accelerate -n 20 --no-pager -o cat")
        raise


def backup(con, token):
    """The programs for a modem and a UPS run only while something uses them."""
    units = "kvguard-ups.service", "kvguard-ups-driver.service", "ModemManager.service"
    def on(c):
        c["ups"] = {"connection": "usb"}
        c["interfaces"].append({"name": "wwan0", "type": "mobile", "mode": "none", "mobile": {"onDemand": True}})
        next(i for i in c["interfaces"] if i["type"] == "ethernet")["lldp"] = True
    code, out = con.run("pgrep 'upsd|usbhid-ups|ModemManager|nut-'")
    assert code != 0, "runs without a need: " + out
    # Neither is there, so new settings for them are refused. A backup of another machine keeps them.
    before = api("GET", "/config/draft", token=token)
    ours = before["config"]
    on(ours)
    d = api("PUT", "/config/draft", {"revision": before["revision"], "config": ours}, token)
    assert {tuple(p["path"]) for p in d["problems"]} == {("ups", "connection"), ("interfaces", "wwan0")}, d["problems"]
    try:
        api("POST", "/config/commit", {"revision": d["revision"], "confirmMinutes": 0}, token)
        raise AssertionError("a UPS that is not there was accepted")
    except RuntimeError as e:
        assert "409" in str(e) or "422" in str(e) or "400" in str(e), e
    can = {c["name"]: c["available"] for c in api("GET", "/status/capabilities", token=token)["capabilities"]}
    assert not can["ups"] and not can["mobile"] and can["modules"], can
    api("DELETE", "/config/draft", token=token)
    text = api("POST", "/config/backup", {}, token)["text"]
    text += "\nups {\n    connection usb;\n}\ninterface wwan0 {\n    type mobile;\n    mode none;\n    mobile {\n        on-demand true;\n    }\n}\n"
    d = api("PUT", "/config/draft/file", {"text": text}, token)
    assert not d["problems"] and len(d["missing"]) == 2, d
    api("POST", "/config/commit", {"revision": d["revision"], "confirmMinutes": 0}, token)
    try:
        for cmd in ("systemctl is-active kvguard-ups ModemManager", "journalctl -b -u kvguard-ups-driver | grep -i 'no matching HID UPS found'", "ss -Hltn sport = :3493 | grep 127.0.0.1"):
            wait(cmd, lambda: con.run(cmd)[0] == 0, 60)
        wait("the state of the UPS", lambda: "error" in api("GET", "/status/ups", token=token), 30)
        wait("the modem service", lambda: "no modem with" in api("GET", "/status/mobile", token=token)[0].get("error", ""), 60)
        assert isinstance(api("GET", "/status/lldp", token=token), list)
    except Exception:
        print(con.run("systemctl status --no-pager " + " ".join(units))[1], api("GET", "/status/mobile", token=token), api("GET", "/status/ups", token=token))
        raise
    def off(c):
        c.pop("ups")
        c["interfaces"] = [i for i in c["interfaces"] if i["name"] != "wwan0"]
        for i in c["interfaces"]:
            i.pop("lldp", None)
    change(token, off)
    code, out = con.run("pgrep 'upsd|usbhid-ups|ModemManager'")
    assert code != 0, "still runs: " + out


def hardened(con):
    """Nothing is there, open or allowed that a firewall does not need."""
    def check(cmd, wrong):
        code, out = con.run(cmd)
        assert code == 0, wrong + ": " + out
        return out
    check("! find / -xdev -type f -perm /6000 | grep -v -e /dbus-daemon-launch-helper -e /unix_chkpwd", "programs that give their user more rights")
    check("! touch /usr/x 2>/dev/null && ! touch /boot/x 2>/dev/null && ! touch /usr/bin/x 2>/dev/null", "programs and the kernel can be changed")
    check("for d in /var/log /var/lib/kvguard /var/lib/kvguard-bastion /var/lib/kvguard-updates; do findmnt -no OPTIONS --mountpoint $d | grep noexec | grep nosuid | grep nodev || exit 1; done", "data can be run")
    check("grep -F '[integrity]' /sys/kernel/security/lockdown", "the running kernel can be changed")
    check("test $(sysctl -n kernel.kptr_restrict kernel.unprivileged_bpf_disabled kernel.yama.ptrace_scope kernel.kexec_load_disabled kernel.unprivileged_userns_clone | tr -d '\\n') = 21210", "settings of the kernel")
    check("! dpkg -l cron ifupdown dhcpcd-base tasksel vim-tiny vim-common os-prober installation-report 2>/dev/null | grep ^ii", "packages that nothing needs")
    check("! modprobe -q dccp && ! modprobe -q sctp && ! modprobe -q tipc", "protocols that nothing needs")
    check("sshd -t && sshd -T | grep -x 'allowtcpforwarding no' && sshd -T | grep -x 'permitrootlogin prohibit-password\\|permitrootlogin without-password'", "settings of SSH")
    check("aa-status --enabled", "AppArmor is off")
    check("test $(grep -c 'superusers=\"\"' /var/lib/kvguard/boot/grub/grub.cfg) = 1", "the boot menu can be changed")
    # Whatever listens for others is known.
    out = check("ss -Hltnp | grep -v -e '127.0.0' -e '\\[::1\\]'", "nothing listens")
    print(out, flush=True)
    who = set(re.findall(r'users:\(\("([^"]+)"', out))
    assert who <= {"kvguardd", "sshd", "systemd", "dnsmasq", "haproxy", "charon-systemd", "bgpd", "ospfd", "zebra", "k3s", "tailscaled", "unbound", "zerotier-one"}, who
    # DNS64 listens everywhere, because questions are redirected to it. Nobody
    # reaches it another way, and unbound listens for nothing else.
    ports = {l.split()[3].rsplit(":", 1)[1] for l in out.splitlines() if '"unbound"' in l}
    assert ports <= {"5364"}, ports
    for port in ports:
        try:
            socket.create_connection(("192.168.1.1", int(port)), 3).close()
        except OSError:
            continue
        raise AssertionError(f"port {port} of unbound can be reached")
    print(con.run("df -h / /var/log /var/lib/kvguard; dpkg-query -W | wc -l; dpkg-query -W -f '${Installed-Size} ${Package}\\n' | sort -rn | head -25 | paste -sd' '; systemd-analyze security --no-pager | grep -e kvguard -e ssh -e snmp | cut -c1-60")[1], flush=True)


def attacked(con):
    """Tries known kinds of attacks on the web interface and API, from an address
    of its own, because the firewall blocks it."""
    memory = lambda: int(con.run("ps -o rss= -p $(systemctl show -p MainPID --value kvguardd)")[1].split()[-1]) // 1024
    before = memory()
    sh("ip", "addr", "replace", "192.168.1.66/24", "dev", "kvguardlan")
    sh(sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../security/attack.py"), "192.168.1.1", ADMIN, "--from", "192.168.1.66")
    sh("ip", "addr", "del", "192.168.1.66/24", "dev", "kvguardlan")
    after = memory()
    assert after < before + 150, f"strangers use up the memory: {before} MB before, {after} MB after"


def shells(con, token):
    """Users of the firewall get its command line on the console and with SSH.
    Only root gets a shell."""
    key = W("key")
    for f in (key, key + ".pub"):
        if os.path.exists(f):
            os.remove(f)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)

    def ssh(who, *cmd, password=None, extra=(), program="ssh", **kw):
        with_password = ["-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1"] if password else ["-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
        r = subprocess.run((["sshpass", "-p", password] if password else []) + [program, "-F", "none", *extra, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", *with_password,
                           who + "@192.168.1.1", *cmd], capture_output=True, text=True, timeout=60 * SLOW, **kw)
        return r.returncode, r.stdout + r.stderr

    code, out = ssh("admin", "show status", password=ADMIN)
    assert code == 0 and "Software" in out, out
    code, out = ssh("admin", password="wrong-password")
    assert code == 255 and "denied" in out, out
    code, out = ssh("root", "id", password=PASSWORD, extra=["-o", "LogLevel=INFO"])
    assert code == 255 and "uid=" not in out, "root gets in with a password: " + out
    assert "only with a key" in out, "root does not read why: " + out
    code, out = ssh("admin", "show status")
    assert code == 255, "a key that nobody added works: " + out
    pub = open(key + ".pub").read().strip()
    change(token, lambda c: next(u for u in c["users"] if u["name"] == "admin").update(sshKeys=[{"name": "test", "key": pub}]))
    code, out = ssh("admin", "show status")
    assert code == 0 and "Software" in out, out
    # The command line of a terminal, and commands from a file.
    code, out = ssh("admin", extra=["-tt"], input="show status\rexit\r")
    assert code == 0 and "Software" in out, out
    code, out = ssh("admin", input="configure\nset zone from-ssh\ncommit permanent\n")
    assert code == 0 and "from-ssh" in [z["name"] for z in api("GET", "/config/running", token=token)["zones"]], out
    assert any(e["user"] == "admin" and e.get("address") == "192.168.1.2" and e["ok"] for e in api("GET", "/audit", token=token)), "the record does not say who did it"
    # No way out of it.
    for cmd in ("id", "bash -c id", "/bin/sh -c id", "show status; id", "show status\nid", "$(id)", "!id", "configure\nload /etc/passwd"):
        code, out = ssh("admin", cmd)
        assert "uid=" not in out and "root:" not in out, f"{cmd}: {out}"
    code, out = ssh("admin", extra=["-tt"], input="id\r!sh\r\x1a\x1cid\rexit\r")
    assert "uid=" not in out, out
    code, out = ssh("admin", extra=["-s"], input="", program="ssh")
    assert "uid=" not in out, out
    code, out = ssh("admin", extra=["-W", "127.0.0.1:4443"], input="")
    assert code != 0, "SSH passes connections on"
    r = subprocess.run(["sftp", "-F", "none", "-i", key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-b", "-", "admin@192.168.1.1"],
                       input="get /etc/passwd /dev/null\n", capture_output=True, text=True, timeout=60 * SLOW)
    assert r.returncode != 0, "files can be copied"
    # Root gets a shell, with a key.
    assert ssh("root", "id")[0] == 255
    con.run(f"mkdir -p -m700 /root/.ssh; echo '{pub}' >/root/.ssh/authorized_keys")
    code, out = ssh("root", "id")
    assert code == 0 and "uid=0" in out, out
    con.run("rm /root/.ssh/authorized_keys")
    # The numbers of users exist only while they may do something.
    code, out = con.run("getent passwd admin && systemctl is-active user@50000.service")
    assert "/usr/lib/kvguard/kvguard-shell" in out and code != 0, out
    # Somebody without rights is nobody on this machine.
    change(token, lambda c: c["users"].append({"name": "bob", "password": "a-long-password-1"}))
    assert con.run("getent passwd bob")[0] != 0, "a user without a role can sign in"
    change(token, lambda c: c["users"].append({"name": "eve", "role": "viewer", "password": "a-long-password-2"}))
    code, out = ssh("eve", "show interfaces", password="a-long-password-2")
    assert code == 0 and "INTERFACE" in out, out
    code, out = ssh("eve", input="configure\nset zone from-eve\ncommit permanent\n", password="a-long-password-2")
    assert "role" in out and "from-eve" not in [z["name"] for z in api("GET", "/config/running", token=token)["zones"]], out

    # The console of the machine.
    con.s.sendall(b"exit\n")
    time.sleep(2)
    con.login("admin", ADMIN)
    start = len(log())
    con.s.sendall(b"show status\r")
    wait("the command line on the console", lambda: "Software" in log()[start:], 30)
    con.s.sendall(b"id\r")
    time.sleep(2)
    assert "uid=" not in log()[start:], log()[start:]
    con.s.sendall(b"exit\r")
    time.sleep(2)
    con.login()

    def off(c):
        c["users"] = [u for u in c["users"] if u["name"] not in ("bob", "eve")]
        next(u for u in c["users"] if u["name"] == "admin")["sshKeys"] = []
    change(token, off)
    assert con.run("getent passwd eve")[0] != 0


def upload(name, token):
    print(f"update: {name}", flush=True)
    before = api("GET", "/status/updates", token=token)
    out = subprocess.run(["curl", "-sSk", "--fail-with-body", "-T", name if os.path.exists(name) else os.path.join(args.patches or args.updates, f"test-{name}.update"), "-H", "Authorization: Bearer " + token,
                          "-H", "Content-Type: application/octet-stream", f"https://192.168.1.1:{web_port()}/api/v1/updates/file"], capture_output=True, text=True)
    assert out.returncode == 0 and json.loads(out.stdout)["newer"], out.stdout + out.stderr
    return before


class Traffic:
    """A connection through the firewall and a ping five times a second. Both
    must go on while an update is installed."""

    def __init__(self):
        self.bytes, self.gap, self.error = 0, 0, None
        self.listener = socket.create_server(("0.0.0.0", 8097))
        threading.Thread(target=self.serve, daemon=True).start()
        self.client = socket.socket()
        self.client.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"kvguardlan")
        self.client.settimeout(20)
        self.client.connect(("10.0.2.2", 8097))
        threading.Thread(target=self.read, daemon=True).start()
        self.ping = subprocess.Popen(["ping", "-i", "0.2", "-W", "2", "-I", "kvguardlan", "10.0.2.2"], stdout=subprocess.PIPE, text=True)

    def serve(self):
        c, _ = self.listener.accept()
        try:
            while True:
                c.sendall(b"x" * 1000)
                time.sleep(0.05)
        except OSError:
            pass

    def read(self):
        last = time.time()
        try:
            while b := self.client.recv(65536):
                self.bytes, self.gap, last = self.bytes + len(b), max(self.gap, time.time() - last), time.time()
            self.error = "closed"
        except OSError as e:
            self.error = str(e)

    def end(self):
        count, gap, error = self.bytes, self.gap, self.error
        self.ping.send_signal(signal.SIGINT)
        out = self.ping.communicate()[0]
        self.client.close()
        self.listener.close()
        sent, got = map(int, re.search(r"(\d+) packets transmitted, (\d+) received", out).groups())
        print(f"{sent - got} of {sent} pings lost, a connection had {count} bytes and waited at most {gap:.1f} seconds", flush=True)
        assert count and not error, f"the connection ended: {error}"
        assert sent - got <= 2 and gap < 3, "traffic stops during the update"


def live_update(name, token, con, source="uploaded", module=None):
    """Installs an update that needs no restart. The machine, connections through
    it and people who are signed in must not notice."""
    boot = lambda: con.run("cat /proc/sys/kernel/random/boot_id")[1].split()[-1]
    last, started = upload(name, token).get("last"), boot()
    traffic, start = Traffic(), time.time()
    api("POST", "/updates/install", {"source": source, "name": module} if module else {"source": source}, token)

    def done():
        s = api("GET", "/status/updates", token=token)
        job = s.get("job") or {}
        if s.get("last") != last and (not job or job.get("error")):
            return s
        assert not job.get("error"), job
    s = wait("the end of the update", done, 900)
    print(f"done after {time.time() - start:.0f} seconds: {s['last']}", flush=True)
    traffic.end()
    assert s["last"].get("live") and boot() == started, "the firewall restarted"
    return s


def install_update(name, token):
    """Uploads an update and restarts into it. Returns once a system is up that
    is not on trial, with a new session."""
    before = upload(name, token)
    api("POST", "/updates/install", {"source": "uploaded", "restart": True}, token)
    return installed(before.get("last"), token)


def scheduled_update(name, token):
    """Lets the firewall find an update in a list, and install it and restart by
    itself, because the time for that has come."""
    print(f"update at a set time: {name}", flush=True)
    last = api("GET", "/status/updates", token=token).get("last")
    with tarfile.open(os.path.join(args.updates, f"test-{name}.update")) as t:
        x = json.load(t.extractfile("manifest.json"))
    file = f"test-{name}.update"
    offer = {"version": x["version"], "architecture": x["architecture"], "built": x["built"], "security": False, "url": file}
    os.makedirs(W("versions"), exist_ok=True)
    if not os.path.exists(W("versions/" + file)):
        os.symlink(os.path.abspath(os.path.join(args.updates, file)), W("versions/" + file))
    with open(W("versions/versions.json"), "w") as f:
        json.dump({"versions": [offer]}, f)
    server = subprocess.Popen([sys.executable, "-m", "http.server", "8098", "-b", "192.168.1.2", "-d", W("versions")], stderr=subprocess.DEVNULL)
    try:
        # Releases leave out a build like this one.
        change(token, lambda c: c.update(updates={"url": "http://192.168.1.2:8098/versions.json"}))
        s = api("POST", "/updates/check", token=token)
        assert "online" not in s and "held" not in s and not s.get("checkError"), s
        zone = zoneinfo.ZoneInfo(api("GET", "/config/running", token=token)["system"].get("timezone") or "UTC")
        now = datetime.datetime.now(zone).strftime("%H:%M")
        change(token, lambda c: c["updates"].update(channel="nightly", automatic="restart", installTime=now))
        token, s = installed(last, token)
    finally:
        server.kill()
    assert s["nextInstall"], s
    change(token, lambda c: c.pop("updates"))
    return token, s


def installed(last, token):
    start = time.time()
    lost = 0
    while True:
        # Traffic goes on during the installation.
        lost += not subprocess.run(["ping", "-c", "1", "-W", "2", "-I", "kvguardlan", "10.0.2.2"], capture_output=True).returncode == 0
        try:
            job = api("GET", "/status/updates", token=token).get("job") or {}
        except (OSError, http.client.HTTPException):
            break  # it restarts
        assert not job.get("error"), job
        if job.get("step") == "restarting":
            break
        assert time.time() - start < 1200 * SLOW, "the installation does not end"
        time.sleep(1)
    print(f"installed in {time.time() - start:.0f} seconds, {lost} pings lost", flush=True)
    assert lost <= 1, "traffic stops during the installation"
    return settled(last)


def settled(last):
    start = time.time()

    def done():
        t = api("POST", "/session", {"username": "admin", "password": ADMIN})["token"]
        s = api("GET", "/status/updates", token=t)
        return (t, s) if s.get("last") != last else None
    t, s = wait("the end of the trial", done, 900)
    print(f"decided after {time.time() - start:.0f} seconds: {s['last']}", flush=True)
    return t, s


def trust(con, file, name="kvguard"):
    """Makes this firewall take the updates of updates.sh, which no other takes."""
    key = open(file).read().strip()
    at = f"/usr/share/{name}/update-keys/" + os.path.basename(file)
    code, out = con.run(f"mount -o remount,rw,bind /usr && echo {key} >{at} && chmod 644 {at}; r=$?; mount -o remount,ro,bind /usr; (exit $r)")
    assert code == 0, out


def volumes(con):
    """Whether what each system has for itself is on the data partition, now and
    after the next start."""
    system = re.search(r"@platform-([ab])", con.run("findmnt -no SOURCE /var/lib/kvguard-platform | cat")[1])[1]
    now, later = con.run("findmnt -rno SOURCE /var/lib/kvguard-ai | cat")[1], con.run("grep kvguard-ai /etc/fstab")[1]
    return f"[/@ai-{system}]" in now and f"subvol=@ai-{system}," in later


def patches(con, token, first):
    """Our own programs change without a restart, and a broken version goes away
    the same way."""
    state = lambda s: {x["state"]: x["version"] for x in s["systems"]}
    s = live_update("a.broken", token, con)
    assert s["last"]["undone"] and "control service" in s["last"]["reason"] and state(s)["running"] == first and "previous" in state(s), s
    code, out = con.run("dpkg-query -W kvguard; kvguardd -version; systemctl --failed --no-legend --plain")
    assert "+a.broken" not in out and not re.search(r"kvguard\S*\.service", out), out
    # A version before the AI gateway did not have its directory on the data partition.
    assert volumes(con), "a directory is not on the data partition"
    code, out = con.run("umount /var/lib/kvguard-ai && sed -i '/kvguard-ai /d' /etc/fstab")
    assert code == 0 and not volumes(con), out
    # The other system gets the configuration of now, unless it cannot read that.
    other = next(x["name"] for x in s["systems"] if x["state"] == "previous")
    saved = f"/var/lib/kvguard-updates/saved/{other}"
    code, out = con.run("cat /var/lib/kvguard/boot/disk.json")
    fs = json.loads(out[out.index("{"):out.rindex("}") + 1])["systems"][other]["fileSystem"]
    code, out = con.run(f"mkdir -p {saved} && touch {saved}/older && mount --mkdir -o ro UUID={fs} /run/other")
    assert code == 0, out
    reads = con.run("p=/run/other/usr/sbin/kvguardd; [ -e $p ] || p=/run/other/usr/sbin/ngfwd; $p -check -state /var/lib/kvguard")[0] == 0
    assert con.run("umount /run/other")[0] == 0
    s = live_update("b.live", token, con)
    code, out = con.run(f"ls {saved}")
    assert "ngfw.conf" in out and ("older" not in out) == reads, f"the other system reads the configuration: {reads}. Its copy: {out}"
    assert volumes(con), "the update did not add the new directory: " + con.run("grep kvguard-ai /etc/fstab; findmnt /var/lib/kvguard-ai; ls -A /var/lib/kvguard-ai; journalctl -b -u kvguard-volumes --no-pager | cat")[1]
    assert not s["last"]["undone"] and state(s)["running"] == first + "+b.live" and "previous" in state(s), s
    code, out = con.run("dpkg-query -W kvguard; findmnt -no OPTIONS /usr | cat; ls /usr/sbin/policy-rc.d; dpkg --audit")
    assert "+b.live" in out and re.search(r"\bro\b", out) and "No such file" in out, out


def synchronize(con, token):
    """The other partition becomes a copy of the running version, without a
    restart. One that was interrupted is not there. Returns a session in the copy."""
    boot = lambda: con.run("cat /proc/sys/kernel/random/boot_id")[1].split()[-1]
    status = lambda: api("GET", "/status/updates", token=token)
    begun = boot()
    running = next(x for x in status()["systems"] if x["state"] == "running")
    other = {"a": "b", "b": "a"}[running["name"]]
    api("POST", "/updates/synchronize", None, token)
    wait("the copy to begin", lambda: ((status().get("job") or {}).get("percent") or 0) > 5, 300)
    try:
        api("POST", "/updates/synchronize", None, token)
        raise AssertionError("two copies at once")
    except RuntimeError as e:
        assert "busy" in str(e), e
    con.run("systemctl kill -s KILL kvguard-update.service")
    # For a moment systemd still cleans up after it.
    wait("the end of it", lambda: "interrupted" in ((status().get("job") or {}).get("error") or ""), 60)
    s = status()
    assert [x["name"] for x in s["systems"]] == [running["name"]], s
    code, out = con.run(f"grep -c \"id '{other}'\" /var/lib/kvguard/boot/grub/grub.cfg")
    assert code != 0, "the boot menu has an incomplete copy"
    traffic, start = Traffic(), time.time()
    api("POST", "/updates/synchronize", None, token)

    def done():
        s = status()
        job = s.get("job") or {}
        assert not job.get("error"), job
        return None if job else s
    s = wait("the copy", done, 900)
    print(f"synchronized after {time.time() - start:.0f} seconds", flush=True)
    traffic.end()
    assert boot() == begun, "the firewall restarted"
    copy = next(x for x in s["systems"] if x["name"] == other)
    assert copy["version"] == running["version"] and copy["state"] == "previous", s
    api("POST", "/updates/start", {"system": other}, token)
    token, s = settled(s.get("last"))
    assert not s["last"]["undone"] and next(x["name"] for x in s["systems"] if x["state"] == "running") == other, s
    con.login()
    code, out = con.run("dpkg --audit; systemctl --failed --no-legend --plain")
    assert not re.search(r"\.(service|mount|timer)\s", out), out
    return token


def part(token, name):
    return next(p for p in api("GET", "/status/updates", token=token)["parts"] if p["name"] == name)


def one_module(con, token):
    """A module gets a newer version without the rest of the firewall."""
    running = next(x["version"] for x in api("GET", "/status/updates", token=token)["systems"] if x["state"] == "running")
    s = live_update("m.ips", token, con, "module", "ips")
    assert s["last"]["module"] == "ips" and not s["last"]["undone"], s
    assert next(x["version"] for x in s["systems"] if x["state"] == "running") == running, s
    code, out = con.run("dpkg-query -W kvguard kvguard-ips; ls /usr/sbin/policy-rc.d")
    assert "+m.ips" in out and "No such file" in out, out
    assert part(token, "ips")["version"].endswith("+m.ips)") and "-test" in part(token, "ips")["version"] and "newer" not in part(token, "ips"), part(token, "ips")


def base_os(con, token):
    """Newer parts of Debian come from its own servers and need no release."""
    code, out = con.run("sed -i '/^Package: tzdata$/,/^$/s/^Version: .*/Version: 2020a-0+deb13u1/' /var/lib/dpkg/status && dpkg-query -W tzdata")
    assert code == 0 and "2020a" in out, out
    api("POST", "/updates/check", token=token)
    s = wait("the look at Debian", lambda: (lambda x: None if x.get("checking") else x)(api("GET", "/status/updates", token=token)), 300)
    p = part(token, "base-os")
    print("base OS:", json.dumps(p), flush=True)
    assert not p.get("error") and any(x["name"] == "tzdata" and x["from"].startswith("2020a") for x in p["packages"]), p
    assert p["size"] > 0 and "waiting" not in s, s
    api("POST", "/updates/install", {"source": "base-os", "restart": True}, token)
    token, s = installed(s.get("last"), token)
    assert s["last"].get("baseOs") and not s["last"]["undone"], s
    con.login()
    code, out = con.run("dpkg-query -W tzdata; dpkg --audit; systemctl --failed --no-legend --plain")
    assert "2020a" not in out and not re.search(r"\.(service|mount|timer)\s", out), out
    assert volumes(con), "a directory is not on the data partition"
    # What the other partition had is still there, so it does not come up again.
    api("POST", "/updates/check", token=token)
    wait("another look at Debian", lambda: not api("GET", "/status/updates", token=token).get("checking"), 300)
    p = part(token, "base-os")
    assert not p.get("error") and "newer" not in p, p
    return token


def real_modules(con, token):
    """Updates of modules as firewalls get them, while the modules work. Returns
    the configuration with the modules on, from before the updates."""
    def on(c):
        c["policies"][0]["ips"] = "block"
        c["ips"] = {"enabled": True}
        c["dnsFilter"] = {"enabled": True}
        c["aiGateway"] = AI_GATEWAY
    service = ai_service()
    change(token, on)
    before = api("GET", "/config/running", token=token)
    states = lambda: {m["name"]: m["state"] for m in api("GET", "/status/modules", token=token)}
    running = lambda: all(states().get(n) == "running" for n in ("platform", "ips", "dns-filter", "ai-gateway"))
    answer = lambda: "small Bearer real-key [email 1]" in ask_ai()
    wait("the modules", running, 900)
    wait("an answer of the AI gateway", answer, 120)
    for f in sorted(os.listdir(args.modules)):
        if not f.endswith(".update"):
            continue
        with tarfile.open(os.path.join(args.modules, f)) as t:
            x = json.load(t.extractfile("manifest.json"))
        s = live_update(os.path.join(args.modules, f), token, con, "module", x["module"])
        assert not s["last"]["undone"], s
        assert running() and part(token, x["module"])["version"].split()[0] == x["program"], (states(), part(token, x["module"]))
        wait("an answer of the AI gateway", answer, 120)
    service.kill()
    return before


def updates(con, token):
    """Updates that work stay, the others are undone without anybody's help."""
    zones = lambda t: [z["name"] for z in api("GET", "/config/running", token=t)["zones"]]
    state = lambda s: {x["state"]: x["version"] for x in s["systems"]}
    s = api("GET", "/status/updates", token=token)
    assert s["supported"] and [x["state"] for x in s["systems"]] == ["running"], s
    first = state(s)["running"]
    trust(con, os.path.join(args.updates, "test.pub"))
    con.run(f"echo {240 if SLOW == 1 else 3600} >/etc/kvguard/trial-seconds")
    if SLOW == 1:
        change(token, lambda c: c["zones"].append({"name": "before-update"}))
        patches(con, token, first)
        token = synchronize(con, token)
        running = first + "+b.live"
        # This one changes how the firewall starts, so it goes to the other partition.
        token, s = install_update("c.hanging", token)
        assert s["last"]["undone"] and "hung" in s["last"]["reason"] and state(s) == {"running": running, "failed": f"{first}+c.hanging"}, s
        assert "before-update" in zones(token), "the configuration is gone"
        assert not api("GET", "/status", token=token).get("fault")
    else:
        running = first
    token, s = scheduled_update("d.good", token)
    assert not s["last"]["undone"] and state(s) == {"running": first + "+d.good", "previous": running}, s
    con.login()
    code, out = con.run("cat /proc/cmdline; findmnt -no OPTIONS / | cat; findmnt -no OPTIONS /var/log | cat; ls /boot; cat /boot/ngfw.cfg; cat /sys/class/watchdog/*/state; systemctl --failed --no-legend --plain")
    print(out, flush=True)
    assert "subvol=/@log" in out, out
    root = re.search(r"root=UUID=(\S+)", out)[1]
    code, out = con.run("findmnt -no SOURCE /var/lib/kvguard-platform | cat")
    name = next(x["name"] for x in s["systems"] if x["state"] == "running")
    assert f"@platform-{name}" in out, out
    code, out = con.run("cat /var/lib/kvguard/boot/disk.json")
    assert json.loads(out[out.index("{"):out.rindex("}") + 1])["systems"][name]["fileSystem"] == root, f"{root} is not the system {name}: {out}"
    if SLOW > 1:
        return token
    # The watchdog of the trial must have stopped.
    time.sleep(max(0, 260 - float(con.run("cut -d' ' -f1 /proc/uptime")[1].split()[0])))
    assert api("GET", "/status", token=token)["softwareVersion"] == first, "the package has another program inside"
    # By hand there is a way back, which keeps newer changes.
    change(token, lambda c: c["zones"].append({"name": "after-update"}))
    back = next(x["name"] for x in s["systems"] if x["state"] == "previous")
    api("POST", "/updates/start", {"system": back}, token)
    token, s = settled(s["last"])
    assert not s["last"]["undone"] and state(s) == {"running": running, "previous": first + "+d.good"}, s
    assert {"before-update", "after-update"} <= set(zones(token)), zones(token)
    return token


def blank(name):
    if os.path.exists(W(name)):
        os.remove(W(name))
    sh("qemu-img", "create", "-q", "-f", "qcow2", W(name), "16G")


def off(vm, con):
    con.s.sendall(b"systemctl poweroff\n")
    vm.wait(300 * SLOW)


def drives(con, token, vm):
    """Everything goes to a second drive. The firewall works without the first
    one, updates itself on the mirror, and fills an empty drive again."""
    st = lambda: api("GET", "/status/drives", token=token)
    states = lambda: {d.get("serial", "missing"): d["state"] for d in st()["drives"]}
    started = lambda: wait("a session", lambda: api("POST", "/session", {"username": "admin", "password": ADMIN})["token"], 300)
    config = lambda: api("GET", "/config/running", token=token)

    def expect(want, seconds=600):
        def there():
            job = st().get("job") or {}
            assert not job.get("error"), job
            return states() == want
        try:
            wait(f"the drives {want}", there, seconds)
        except RuntimeError:
            print(st(), con.run("cat /proc/mdstat /var/log/kvguard/update.log; lsblk")[1], flush=True)
            raise
    s = st()
    assert s["supported"] and s["state"] == "single" and states() == {"disk": "system", "second": "free"}, s
    name = lambda serial: next(d["name"] for d in st()["drives"] if d.get("serial") == serial)
    try:
        api("POST", "/drives/mirror", {"drive": name("disk")}, token)
        raise AssertionError("the only drive can be erased")
    except RuntimeError as e:
        assert "in use" in str(e), e
    if args.updates and SLOW == 1:
        # The version that did not work stays on the other partition.
        wait("the way to the internet", lambda: subprocess.run(["ping", "-c", "1", "-W", "2", "-I", "kvguardlan", "10.0.2.2"], capture_output=True).returncode == 0, 60)
        con.run("echo 240 >/etc/kvguard/trial-seconds")
        trust(con, os.path.join(args.updates, "test.pub"))
        token, s = install_update("b.broken", token)
        assert s["last"]["undone"], s
        con.login()
    versions = {x["version"] for x in api("GET", "/status/updates", token=token)["systems"]}
    api("POST", "/drives/mirror", {"drive": name("second")}, token)
    start = time.time()

    def moved():
        global_token = api("POST", "/session", {"username": "admin", "password": ADMIN})["token"]
        s = api("GET", "/status/drives", token=global_token)
        assert not s.get("undone") and not (s.get("job") or {}).get("error"), s
        return global_token if s["state"] in ("rebuilding", "mirrored") else None
    token = wait("the mirror", moved, 900)
    print(f"runs from the mirror after {time.time() - start:.0f} seconds", flush=True)
    con.login()
    expect({"disk": "good", "second": "good"})
    print(f"mirrored after {time.time() - start:.0f} seconds", con.run("cat /proc/mdstat; cat /proc/cmdline; efibootmgr; btrfs filesystem show")[1], flush=True)
    assert {x["version"] for x in api("GET", "/status/updates", token=token)["systems"]} == versions, "a version is gone"
    assert con.run("btrfs filesystem show | grep -c devid | grep -x 1")[0] == 0, "the data is on more than the mirror"

    # The first drive breaks while the firewall runs, and later it starts without.
    code, out = con.run(f"echo 1 >$(readlink -f /sys/block/{name('disk')}/device/..)/remove")
    assert code == 0, out
    wait("the loss of a drive", lambda: st()["state"] == "degraded" and states() == {"missing": "missing", "second": "good"}, 120)
    wait("the event", lambda: "storage-drive-failed" in json.dumps(api("GET", "/status/alerts", token=token)), 30)
    change(token, lambda c: c["zones"].append({"name": "one-drive"}))
    off(vm, con)
    blank("third.qcow2")
    vm = qemu(drives=("second.qcow2", "third.qcow2"))
    token = started()
    con = Console()
    con.login()
    assert "one-drive" in [z["name"] for z in config()["zones"]]
    code, out = con.run("systemctl --failed --no-legend --plain --type=mount")
    assert not out.strip(), out
    # The one that is not used right away has to be there for updates.
    api("POST", "/drives/mirror", {"drive": name("third")}, token)
    expect({"second": "good", "third": "good"})
    if args.updates and SLOW == 1:
        token, s = install_update("c.hanging", token)
        assert s["last"]["undone"] and "hung" in s["last"]["reason"], s
        token, s = install_update("d.good", token)
        assert not s["last"]["undone"], s
        con.login()
    # Take the older one out. The replacement alone starts the new version.
    api("POST", "/drives/remove", {"drive": name("second")}, token)
    wait("the drive to be out", lambda: states().get("second") == "free" and not st().get("job"), 120)
    off(vm, con)
    vm = qemu(drives=("third.qcow2",))
    token = started()
    con = Console()
    con.login()
    assert states()["third"] == "good" and "one-drive" in [z["name"] for z in config()["zones"]], st()
    if args.updates and SLOW == 1:
        assert next(x["version"] for x in api("GET", "/status/updates", token=token)["systems"] if x["state"] == "running").endswith("d.good")


def mirrored(con, token, vm):
    """The installer put everything on two drives. Each starts alone."""
    code, out = con.run("dmesg | grep -i 'secure boot enabled'")
    assert code == 0, "no Secure Boot, so this does not test it"
    print(con.run("tail -n 60 /var/log/kvguard-install.log; cat /etc/fstab")[1], flush=True)
    for left in ("second", "disk"):
        state = lambda: {d.get("serial"): d["state"] for d in api("GET", "/status/drives", token=token)["drives"]}
        try:
            wait("the mirror", lambda: state() == {"disk": "good", "second": "good"}, 600)
        except RuntimeError:
            print(api("GET", "/status/drives", token=token), con.run("cat /proc/mdstat /var/log/kvguard/update.log")[1], flush=True)
            raise
        off(vm, con)
        if left == "disk":
            break
        vm = qemu(drives=(left + ".qcow2",))
        token = wait("a session", lambda: api("POST", "/session", {"username": "admin", "password": ADMIN})["token"], 300)
        assert api("GET", "/status/drives", token=token)["state"] == "degraded"
        con = Console()
        con.login()
        off(vm, con)
        # Together again, the one that was away has to be added.
        vm = qemu(drives=("disk.qcow2", "second.qcow2"))
        token = wait("a session", lambda: api("POST", "/session", {"username": "admin", "password": ADMIN})["token"], 300)
        con = Console()
        con.login()
        wait("the drive that was away", lambda: state()["disk"] in ("failed", "free"), 90)
        api("POST", "/drives/mirror", {"drive": next(d["name"] for d in api("GET", "/status/drives", token=token)["drives"] if d["serial"] == "disk")}, token)
    vm = qemu(drives=("disk.qcow2",))
    wait("the first drive alone", lambda: api("GET", "/setup")["required"] is False, 300)
    con = Console()
    con.login()
    # What Secure Boot accepted is the loader of the package.
    code, out = con.run("d=$(mktemp -d) && mount /dev/vda1 $d && cmp $d/EFI/BOOT/BOOTX64.EFI /usr/lib/shim/shimx64.efi.signed; r=$?; umount $d; (exit $r)")
    assert code == 0, "the boot loader is not the signed one: " + out
    off(vm, con)
    # The menu of the installation medium starts the firewall, also from half a mirror.
    qemu("-drive", f"file={args.iso},if=none,id=cd,media=cdrom,readonly=on", "-device", "ide-cd,drive=cd,bootindex=0", drives=("second.qcow2",))
    wait("the second drive, started by the installation medium", lambda: api("GET", "/setup")["required"] is False, 300)
    con = Console()
    con.login()
    code, out = con.run("efibootmgr | grep \"^Boot$(efibootmgr | sed -n 's/^BootCurrent: //p')\"")
    assert "DVD" in out, "it did not start from the medium: " + out


def upgrade(con, token, vm):
    """An installation as people have it takes an update, goes back, and comes
    again. Then the firmware may insist on signed software."""
    state = lambda s: {x["state"]: x["version"] for x in s["systems"]}
    config = lambda t: api("GET", "/config/running", token=t)

    # What was done by hand on the first firewall.
    code, out = con.run("mount -o remount,rw,bind /boot && echo nomodeset >>/etc/ngfw/cmdline && /usr/lib/ngfw/ngfw-update entry && grep nomodeset /boot/ngfw.cfg")
    assert code == 0, out

    def mine(c):
        next(z for z in c["zones"] if z["name"] == "outside")["access"] = ["https", "ssh", "ping"]
        c["zones"].append({"name": "before-update"})
        inside = next(i for i in c["interfaces"] if "192.168.1.1/24" in (i.get("addresses") or []))
        inside["addresses"].append("10.99.0.1/24")
    change(token, mine)
    first = before = config(token)

    # Versions up to 0.1 kept these apart from the policies. A newer one turns
    # them into policies and standards, which the older one cannot read. It then
    # goes back to the configuration it had before the update.
    apart = ("sourceNat", "destinationNat", "policyRoutes", "publishedServices")
    older = lambda c: any(c.get(k) for k in apart)

    # Versions up to 0.2 had no uuids. A newer one adds them, and that is no change.
    # The older one cannot read them and goes back in the same way.
    linked = lambda c: any("uuid" in z for z in c["zones"])
    def plain(x):
        if isinstance(x, dict):
            return {k: plain(v) for k, v in x.items() if k != "uuid"}
        return [plain(v) for v in x] if isinstance(x, list) else x

    def kept(t):
        nonlocal before
        now = config(t)
        if older(now) and not older(before) or linked(before) and not linked(now):
            before = first
        elif older(before) and not older(now):
            assert [x["to"] for x in now.get("standards") or [] if x.get("sender")] == [x["to"] for x in before["sourceNat"]], now
            before = {k: v for k, v in before.items() if k not in apart}
        lost = [f"{k}: {x}" for k, v in before.items() if isinstance(v, list) for x in plain(v) if x not in plain(now.get(k) or [])]
        assert not lost, "the update changed the configuration: " + "; ".join(lost)
        st = api("GET", "/status", token=t)
        assert not st.get("fault"), st
        con.login()
        code, out = con.run("systemctl --failed --no-legend --plain")
        assert not re.search(r"\.(service|mount|timer)\s", out), "failed units: " + out
        assert subprocess.run(["ping", "-c", "3", "-W", "2", "-I", "kvguardlan", "10.0.2.2"], capture_output=True).returncode == 0, "no forwarding"
        code, out = con.run("cat /etc/resolv.conf; getent ahosts github.com")
        assert code == 0, "the firewall itself finds no names: " + out
        print(out, flush=True)
        return st["softwareVersion"]
    if args.between:
        token, s = install_update(args.between, token)
        assert not s["last"]["undone"], s
        print("starts from", kept(token), flush=True)
        first = before = config(token)
    old = kept(token)
    if args.trust:
        trust(con, args.trust, "ngfw")
    token, s = install_update(args.upgrade, token)
    assert not s["last"]["undone"], s
    new = kept(token)
    assert new != old and state(s) == {"running": new, "previous": old}, s
    # Earlier versions had the web interface on port 443, which now leads to its own.
    assert web_port() == 4443, "the web interface has no port of its own"
    led = subprocess.run(["curl", "-sk", "-m", "10", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", "https://192.168.1.1/system"], capture_output=True, text=True).stdout
    assert led == "308 https://192.168.1.1:4443/system", led
    code, out = con.run("grep -c nomodeset /etc/kvguard/cmdline; findmnt -no SOURCE /var/lib/kvguard && findmnt -no SOURCE /var/lib/kvguard-dns && findmnt -no SOURCE /var/lib/kvguard-volumes && ! grep -E '^[^#].* /var/lib/ngfw' /etc/fstab && ! systemctl list-units --plain --no-legend 'ngfw*' | grep . && ! ls -d /var/lib/ngfw-*.old 2>/dev/null && ls /var/log/kvguard/")
    assert code == 0, "the firewall did not move to the new names: " + out
    print(f"updated from {old} to {new}", con.run("cat /proc/cmdline; efibootmgr; ls -l /boot/efi/EFI/*")[1], flush=True)

    def start(t, s, version):
        api("POST", "/updates/start", {"system": next(x["name"] for x in s["systems"] if x["state"] == "previous")}, t)
        t, s = settled(s["last"])
        assert not s["last"]["undone"] and state(s)["running"] == version == kept(t), s
        return t, s
    change(token, lambda c: c["zones"].append({"name": "after-update"}))
    before = config(token)
    token, s = start(token, s, old)
    print("went back", flush=True)
    token, s = start(token, s, new)
    if args.patches:
        trust(con, os.path.join(args.patches, "test.pub"))
        patches(con, token, new)
        one_module(con, token)
        token = synchronize(con, token)
        token = base_os(con, token)
    if args.modules:
        before = real_modules(con, token)

    off(vm, con)
    os.remove(W("vars.fd"))
    qemu.secure = True
    vm = qemu()
    token = wait("a start with Secure Boot", lambda: api("POST", "/session", {"username": "admin", "password": ADMIN})["token"], 600)
    con = Console()
    kept(token)
    code, out = con.run("dmesg | grep -i 'secure boot enabled'")
    assert code == 0, out
    print("starts with Secure Boot", flush=True)


def arguments(con):
    """Root can give the kernel arguments, although /boot is read-only."""
    code, out = con.run("cp /etc/kvguard/cmdline /tmp/cmdline && echo kvguard.test=1 >>/etc/kvguard/cmdline && /usr/lib/kvguard/kvguard-update entry && grep -c kvguard.test=1 /boot/ngfw.cfg && ! touch /boot/x && cp /tmp/cmdline /etc/kvguard/cmdline && /usr/lib/kvguard/kvguard-update entry && ! grep kvguard.test /boot/ngfw.cfg")
    assert code == 0, out


def keyboard(con, token):
    """The keyboard of the machine itself follows the configuration."""
    for layout, key in ("fr", "a"), ("us", "q"):
        change(token, lambda c: c["system"].update(keyboard=layout))
        code, out = con.run(f"dumpkeys -C /dev/tty1 | grep -E 'keycode +16 = \\+?{key}\\b' && grep 'XKBLAYOUT=\"{layout}\"' /etc/default/keyboard")
        assert code == 0, out


def on_again(c):
    c["ips"] = {"enabled": True}
    c["policies"][0]["ips"] = "block"


def install(drives):
    """Starts the installer. What it needs from a person is on the command line."""
    d = "/install.a64" if arm else "/install.amd"
    sh("xorriso", "-osirrox", "on", "-indev", args.iso, "-extract", d + "/vmlinuz", W("vmlinuz"), "-extract", d + "/initrd.gz", W("initrd.gz"))
    # The answers a person gives, plus the ones from the ISO.
    answers = ["file=/cdrom/kvguard/preseed.cfg", "auto=true", "priority=critical", "DEBIAN_FRONTEND=text", "keyboard-configuration/xkb-keymap=us",
               f"passwd/root-password={PASSWORD}", f"passwd/root-password-again={PASSWORD}", "partman-auto/disk=/dev/vda",
               "partman-partitioning/confirm_write_new_label=true", "partman/choose_partition=finish",
               *(["kvguard.mirror=vdb"] if args.mirror else []), "partman/confirm=true", "partman/confirm_nooverwrite=true", "---", f"console={tty},115200"]
    # A virtual ARM machine has no IDE: its CD is one more virtio drive, which must come after the disk to leave it /dev/vda.
    cd = ("-drive", f"file={args.iso},if=none,id=cd,media=cdrom,readonly=on", "-device", "virtio-blk-pci,drive=cd,addr=12") if arm else ("-cdrom", args.iso)
    return qemu(*cd, "-kernel", W("vmlinuz"), "-initrd", W("initrd.gz"), "-append", " ".join(answers), "-no-reboot", wan=False, drives=drives)


def finish(vm):
    """Waits for the installer, which shows what it does. When it goes quiet, it
    waits for an answer."""
    start = time.time()
    while vm.poll() is None:
        time.sleep(5)
        if "!! ERROR" in log():
            raise RuntimeError("the installer reports an error")
        if time.time() - os.path.getmtime(W("serial.log")) > args.quiet_minutes * 60 or time.time() - start > args.install_minutes * 60:
            raise RuntimeError("the installer does not finish")
    print(f"installed in {(time.time() - start) / 60:.1f} minutes", flush=True)


def main():
    sh("ip", "link", "del", "kvguardlan", check=False)
    sh("ip", "tuntap", "add", "kvguardlan", "mode", "tap")
    sh("ip", "addr", "add", "192.168.1.2/24", "dev", "kvguardlan")
    # The firewall announces itself as the way out for IPv6. Through it, what it
    # sends to the internet would come back to it for ever.
    sh("sysctl", "-qw", "net.ipv6.conf.kvguardlan.accept_ra_defrtr=0")
    sh("ip", "link", "set", "kvguardlan", "up")
    # What the tests ping on the other side of the firewall.
    sh("ip", "route", "replace", "10.0.2.0/24", "via", "192.168.1.1")
    for n in ("vars.fd", "serial.log"):
        if os.path.exists(W(n)):
            os.remove(W(n))
    blank("disk.qcow2")
    blank("second.qcow2")
    both = "disk.qcow2", "second.qcow2"
    keep = args.installed and os.path.join(args.installed, "disk.qcow2")
    installed = bool(keep) and os.path.exists(keep)
    if installed:
        os.remove(W("disk.qcow2"))
        sh("qemu-img", "create", "-q", "-f", "qcow2", "-b", os.path.abspath(keep), "-F", "qcow2", W("disk.qcow2"))
        shutil.copy(os.path.join(args.installed, "vars.fd"), W("vars.fd"))
        print("uses a disk that is installed already", flush=True)
    else:
        vm = install(both if args.mirror else both[:1])
    try:
        if not installed:
            finish(vm)
            os.remove(W("serial.log"))
        if keep and not installed:
            os.makedirs(args.installed, exist_ok=True)
            sh("qemu-img", "convert", "-c", "-O", "qcow2", W("disk.qcow2"), keep)
            shutil.copy(W("vars.fd"), args.installed)
        start = time.time()
        if args.mirror:
            # Both drives start with Secure Boot, also in a machine that does not know them.
            os.remove(W("vars.fd"))
            qemu.secure = True
        vm = qemu(drives=both)
        code = wait("the setup code on the login screen", lambda: re.search(r"first sign-in: (\w+)", log()), 900)[1]
        api_up = wait("the web interface", lambda: api("GET", "/setup"), 60)
        at = "https://192.168.1.1" + ("" if web_port() == 443 else ":4443")
        assert re.search(re.escape(at) + r"\s", log()), "the login screen does not show the address"
        print(f"ready in {time.time() - start:.0f} seconds", flush=True)
        assert api_up["required"] is True
        api("POST", "/setup", {"code": code, "password": ADMIN})
        token = api("POST", "/session", {"username": "admin", "password": ADMIN})["token"]
        st = api("GET", "/status", token=token)
        con = Console()
        con.login()
        assert not st.get("fault"), st
        if args.mirror:
            mirrored(con, token, vm)
            print("PASS", flush=True)
            return
        if args.drives:
            drives(con, token, vm)
            print("PASS", flush=True)
            return
        if args.upgrade:
            upgrade(con, token, vm)
            print("PASS", flush=True)
            return
        ifs = wait("an address from the provider", lambda: [i for i in api("GET", "/status/interfaces", token=token) if any(a.startswith("10.0.2.") for a in i["addresses"])], 60)
        print("outside:", ifs[0]["name"], ifs[0]["addresses"], flush=True)

        # A change through the API shows in the command line.
        draft = api("GET", "/config/draft", token=token)
        draft["config"]["zones"].append({"name": "from-api", "interfaces": []})
        rev = api("PUT", "/config/draft", {"revision": draft["revision"], "config": draft["config"]}, token)["revision"]
        api("POST", "/config/commit", {"revision": rev, "confirmMinutes": 0}, token)
        code, out = con.run("kvguard show configuration")
        assert code == 0 and "from-api" in out, out
        # And the reverse.
        code, out = con.run("printf 'configure\\nset zone from-cli\\ncommit permanent\\n' | kvguard")
        assert code == 0, out
        assert "from-cli" in [z["name"] for z in api("GET", "/config/running", token=token)["zones"]]

        # The time zone, and why a connection to a provider does not come up.
        def commit(change):
            draft = api("GET", "/config/draft", token=token)
            change(draft["config"])
            rev = api("PUT", "/config/draft", {"revision": draft["revision"], "config": draft["config"]}, token)["revision"]
            api("POST", "/config/commit", {"revision": rev, "confirmMinutes": 0}, token)
        def dial(c):
            c["system"]["timezone"] = "Asia/Dubai"
            c["interfaces"].append({"name": "dsl", "type": "pppoe", "mode": "static", "parent": ifs[0]["name"], "username": "me", "password": "none"})
        commit(dial)
        code, out = con.run("date +%Z%z")
        assert "+0400" in out, "the time zone is not in force: " + out
        reason = lambda: next((i.get("problem", "") for i in api("GET", "/status/interfaces", token=token) if i["name"] == "dsl"), "")
        wait("the reason why PPPoE does not connect", lambda: "Nothing answers on" in reason(), 90)
        commit(lambda c: c["interfaces"].pop())

        # Joined ports are made anew when their settings change. What is on top has to follow.
        code, out = con.run("ip link add spare type dummy")
        assert code == 0, out
        def join(c):
            c["interfaces"] += [{"name": "spare", "type": "ethernet", "mode": "none"},
                                {"name": "joined", "type": "bond", "mode": "static", "members": ["spare"], "addresses": ["10.61.0.1/24"], "bondMode": "active-backup"},
                                {"name": "ontop", "type": "vlan", "parent": "joined", "vlanId": 60, "mode": "static", "addresses": ["10.60.0.1/24"]}]
        has = lambda name, a: any(i["name"] == name and a in i["addresses"] for i in api("GET", "/status/interfaces", token=token))
        commit(join)
        wait("a VLAN on joined ports", lambda: has("ontop", "10.60.0.1/24") and has("joined", "10.61.0.1/24"), 30)
        commit(lambda c: c["interfaces"][-2].update(bondMode="lacp"))
        time.sleep(3)
        try:
            wait("the VLAN after a change of the joined ports", lambda: has("ontop", "10.60.0.1/24") and has("joined", "10.61.0.1/24"), 30)
        except RuntimeError:
            print(con.run("ip -br addr; journalctl -u systemd-networkd -n 40 --no-pager -o cat")[1], flush=True)
            raise
        commit(lambda c: c.update(interfaces=c["interfaces"][:-3]))
        con.run("ip link del spare")
        code, out = con.run("systemctl is-failed kvguard-pppoe@dsl")
        assert code != 0, "a stopped connection counts as broken: " + out

        # The proxy answers for a published service, here that its server is away.
        draft = api("GET", "/config/draft", token=token)
        draft["config"]["serverPools"] = [{"name": "none", "servers": [{"name": "none", "address": "192.168.1.250", "port": 80}]}]
        draft["config"]["services"].append({"name": "test-port", "protocol": "tcp", "ports": ["8081"]})
        draft["config"]["policies"].append({"name": "test", "from": "inside", "services": ["test-port"], "action": "allow", "sendTo": {"pool": "none", "mode": "http"}, "webFirewall": {"mode": "block"}})
        rev = api("PUT", "/config/draft", {"revision": draft["revision"], "config": draft["config"]}, token)["revision"]
        api("POST", "/config/commit", {"revision": rev, "confirmMinutes": 0}, token)
        web = lambda path="": subprocess.run(["curl", "-s", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "http://192.168.1.1:8081/" + path], capture_output=True, text=True).stdout
        wait("the proxy", lambda: web() == "503", 60)
        try:
            wait("the web application firewall", lambda: web("?file=../../etc/passwd") == "403", 60)
        except RuntimeError:
            con.run("systemctl status kvguard-webfirewall --no-pager; journalctl -u kvguard-webfirewall -n 20 --no-pager -o cat")
            raise
        print(con.run("systemctl show -p MemoryCurrent kvguard-webfirewall")[1], flush=True)
        code, out = con.run("systemctl is-enabled haproxy")
        assert code != 0, "Debian's own haproxy.service would start too: " + out

        code, out = con.run("systemctl --failed --no-legend --plain")
        assert not re.search(r"\.(service|mount|timer)\s", out), "failed units: " + out
        for unit in ("kvguard-dnsmasq", "kvguard-proxy", "kvguard-webfirewall", "chrony", "systemd-networkd", "ssh"):
            code, out = con.run(f"systemctl is-active {unit}")
            assert code == 0, unit + ": " + out
        for part in ("dns", "reverse-proxy", "time"):  # what they write to the journal is in the log of the firewall
            code, out = con.run(f"kvguard show log service part:{part}")
            assert code == 0 and f" {part} " in out, f"the log has nothing of {part}: " + out
        code, out = con.run("nft list flowtables | grep -c devices")
        assert code == 0, "no fast path: " + out
        code, out = con.run("findmnt -no FSTYPE /; findmnt -no FSTYPE /var/lib/kvguard")
        assert out.split() == ["ext4", "ext4"], out

        hardened(con)
        shells(con, token)
        keyboard(con, token)
        arguments(con)

        names_stay(con, token)

        # Features with a program of their own, in the limits of their units.
        draft = api("GET", "/config/draft", token=token)
        c = draft["config"]
        inside = next(i["name"] for i in c["interfaces"] if "192.168.1.1/24" in (i.get("addresses") or []))
        c["dns"]["encryptedForwarders"] = [{"name": "dns.quad9.net", "addresses": ["9.9.9.9"]}]
        c["system"]["dnsServers"] = ["1.1.1.1"]
        c["igmpProxy"] = {"upstream": ifs[0]["name"], "downstream": [inside]}
        next(i for i in c["interfaces"] if i["name"] == inside)["addresses"].append("fd00:77::1/64")
        c["nat64"] = {"enabled": True, "zone": next(z["name"] for z in c["zones"] if ifs[0]["name"] in z["interfaces"]), "ipv6OnlyNetworks": [inside]}
        c["shaping"] = [{"interface": ifs[0]["name"], "downloadMbit": 100, "uploadMbit": 50}]
        c["radius"] = {"enabled": True, "from": ["inside"]}
        c["radiusClients"] = [{"name": "ap", "address": "192.168.1.2", "secret": "install-test-secret"}]
        c["networkAccounts"] = [{"name": "anna", "password": "install-test"}]
        rev = api("PUT", "/config/draft", {"revision": draft["revision"], "config": c}, token)["revision"]
        api("POST", "/config/commit", {"revision": rev, "confirmMinutes": 0}, token)
        time.sleep(10)
        for unit in ("kvguard-unbound", "kvguard-own-dns", "kvguard-igmpproxy", "kvguard-dnsmasq", "kvguard-nat64", "kvguard-dns64", "kvguard-radius"):
            code, out = con.run(f"systemctl is-active {unit} && test $(systemctl show -P NRestarts {unit}) = 0")
            assert code == 0, unit + ": " + con.run(f"journalctl -b -u {unit} -n 20 --no-pager")[1]
        # An access point asks about a device that nobody knows.
        attributes = b"".join(bytes([kind, 19]) + b"00-11-22-33-44-55" for kind in (1, 31))
        ask = b"\x01\x07" + (20 + len(attributes)).to_bytes(2, "big") + os.urandom(16) + attributes
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
            so.settimeout(10 * SLOW)
            so.sendto(ask, ("192.168.1.1", 1812))
            assert so.recv(4096)[0] == 3, "an unknown device may join"
        wait("the answer to show", lambda: "is not known" in json.dumps(api("GET", "/status/radius", token=token)["recent"]), 20)
        code, out = con.run("tc qdisc show | grep cake")
        assert code == 0, "traffic is not shaped"

        # Tunnels exist, lead somewhere, and come back after a restart.
        draft = api("GET", "/config/draft", token=token)
        draft["config"]["interfaces"] += [
            {"name": "vpn0", "type": "wireguard", "mode": "static", "addresses": ["10.8.0.1/24"], "wireguard": {"listenPort": 51820, "peers": [
                {"name": "branch", "publicKey": "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=", "networks": ["10.20.0.0/16"]}]}},
            {"name": "site0", "type": "ipsec", "mode": "none", "ipsec": {
                "remoteAddress": "198.51.100.7", "presharedKey": "install-test-secret", "remoteNetworks": ["10.30.0.0/16"]}},
            {"name": "users0", "type": "ipsec", "mode": "none", "ipsec": {
                "role": "users", "serverName": "vpn.example.com", "addressPool": "10.9.0.0/24", "clients": [{"name": "anna"}]}},
            {"name": "ovpn0", "type": "openvpn", "mode": "static", "addresses": ["10.10.0.1/24"], "openvpn": {"publicAddress": "vpn.example.com"}},
            # Neither gets out: nothing answers there, and the zone has no policy.
            {"name": "ts0", "type": "tailscale", "mode": "none", "tailscale": {"serverUrl": "http://192.168.1.2:9"}},
            {"name": "cf0", "type": "cloudflared", "mode": "static", "addresses": ["10.255.77.1/30"], "cloudflared": {"token": base64.b64encode(json.dumps(
                {"a": "1" * 32, "t": "11111111-2222-3333-4444-555555555555", "s": base64.b64encode(b"x" * 32).decode()}).encode()).decode()}},
            {"name": "zt0", "type": "zerotier", "mode": "none", "zerotier": {"networkId": "8056c2e21c000001", "networks": ["10.147.17.0/24"]}},
            {"name": "pg0", "type": "pangolin", "mode": "static", "addresses": ["10.255.78.1/30"], "pangolin": {
                "endpoint": "https://192.168.1.2:9", "siteId": "testsite", "secret": "testsecret"}},
            {"name": "ng0", "type": "ngrok", "mode": "static", "addresses": ["10.255.79.1/30"], "ngrok": {
                "authtoken": "testtoken1", "endpoints": [{"name": "web", "address": "192.168.1.1", "port": 80}]}}]
        draft["config"]["zones"].append({"name": "vpn", "interfaces": ["vpn0", "site0", "users0", "ovpn0", "ts0", "cf0", "zt0", "pg0", "ng0"], "access": ["dns"]})
        # Plain tunnels, a VRF, a policy route and routing protocols.
        far = {"remote": "192.168.1.2", "local": "192.168.1.1"}
        draft["config"]["interfaces"] += [
            {"name": "site1", "type": "gre", "mode": "static", "addresses": ["10.40.0.1/30"], "tunnel": far},
            {"name": "vx0", "type": "vxlan", "mode": "static", "addresses": ["10.41.0.1/24"], "tunnel": {**far, "id": 41}},
            {"name": "l2tp0", "type": "l2tp", "mode": "none", "tunnel": {**far, "id": 42}}]
        draft["config"]["vrfs"] = [{"name": "lab", "interfaces": ["vx0"]}]
        draft["config"]["addresses"].append({"name": "movers", "type": "static", "values": ["192.168.1.200"]})
        draft["config"]["policies"].insert(0, {"name": "over-vpn", "from": "inside", "sources": ["movers"], "action": "continue", "wayOut": {"interface": "vpn0", "strict": True}})
        draft["config"]["routing"] = {"bgp": {"as": 65001, "neighbors": [{"address": "10.40.0.2", "as": 65002}]}, "ospf": {"interfaces": [{"interface": "site1"}]}}
        rev = api("PUT", "/config/draft", {"revision": draft["revision"], "config": draft["config"]}, token)["revision"]
        api("POST", "/config/commit", {"revision": rev, "confirmMinutes": 0}, token)
        # A change reaches the running FRRouting without a restart.
        code, out = con.run("pidof bgpd ospfd >/tmp/programs")
        assert code == 0, "FRRouting does not run: " + out
        draft = api("GET", "/config/draft", token=token)
        draft["config"]["routing"]["bgp"]["neighbors"].append({"address": "10.40.0.3", "as": 65003})
        rev = api("PUT", "/config/draft", {"revision": draft["revision"], "config": draft["config"]}, token)["revision"]
        api("POST", "/config/commit", {"revision": rev, "confirmMinutes": 0}, token)
        code, out = con.run("pidof bgpd ospfd | diff /tmp/programs -")
        assert code == 0, "FRRouting restarted: " + out

        def tunnels():
            for cmd in ("wg show vpn0 allowed-ips | grep 10.20.0.0/16", "systemctl is-active kvguard-ipsec",
                        "swanctl --list-conns | grep -E '^(site0|users0):' | wc -l | grep -x 2", "swanctl --list-certs | grep vpn.example.com", "swanctl --list-algs | grep ML_KEM_768",
                        "networkctl list vpn0 site0 users0 --no-legend --no-pager | grep -vc unmanaged | grep -x 3",
                        "systemctl is-active kvguard-openvpn@ovpn0 && ip addr show ovpn0 | grep 10.10.0.1/24", "ps -o user= -C openvpn | grep -vx root",
                        "systemctl is-active kvguard-tailscale && ip link show ts0", "systemctl restart systemd-networkd; sleep 3; ip rule | grep 'lookup 52'",
                        "ip netns exec kvguard-cloudflared ping -c 1 -W 2 10.255.77.1 || ping -c 1 -W 2 10.255.77.2", "journalctl -b -u kvguard-cloudflared | grep 'Starting tunnel'",
                        "ip netns exec kvguard-pangolin ping -c 1 -W 2 10.255.78.1 || ping -c 1 -W 2 10.255.78.2", "journalctl -b -u kvguard-pangolin | grep 'Newt version'",
                        "ip netns exec kvguard-ngrok ping -c 1 -W 2 10.255.79.1 || ping -c 1 -W 2 10.255.79.2", "journalctl -b -u kvguard-ngrok | grep 'cannot connect to ngrok'",
                        "systemctl is-active kvguard-zerotier && ss -Hlunp | grep ':9993 .*zerotier-one'",
                        "ip -d link show site1 | grep 'gre remote 192.168.1.2'", "ip -d link show vx0 | grep 'master lab'", "ip link show l2tp0",
                        "ip rule | grep 'fwmark.*blackhole'", "ip rule | grep -c 'fwmark.*lookup' | grep -vx 0", "systemctl is-active frr",
                        "vtysh -c 'show bgp summary json' | grep -c '10.40.0.[23]\"' | grep -x 2", "vtysh -c 'show ip ospf interface site1' | grep -i 'is up'",
                        "ip route show 10.20.0.0/16 | grep vpn0", "ip route show 10.30.0.0/16 | grep site0", "ip route show 10.9.0.0/24 | grep users0"):
                deadline = time.time() + 60 * SLOW
                while (got := con.run(cmd))[0] != 0:
                    if time.time() > deadline:
                        raise RuntimeError(f"tunnels: {cmd}: {got[1]}\n" + con.run("ip -br link; ip route; journalctl -b --no-pager -n 40 -u kvguardd -u kvguard-ipsec -u systemd-networkd")[1])
                    time.sleep(3)
            # At its start FRRouting complains a lot. That has to end.
            code, out = con.run("sleep 8; test $(journalctl -b -u frr --since -5s -q | wc -l) -lt 10")
            assert code == 0, "FRRouting fills the log: " + con.run("journalctl -b -u frr --since -5s --no-pager | tail -30")[1]
            server = next(x for x in api("GET", "/status/vpn", token=token) if x["interface"] == "ovpn0")
            assert not server.get("error"), f"OpenVPN does not answer: {server}"
            member = next(x for x in api("GET", "/status/vpn", token=token) if x["interface"] == "zt0")
            assert member.get("nodeId"), f"ZeroTier does not answer: {member}"
            st = api("GET", "/status", token=token)
            assert not st.get("fault"), st

        tunnels()

        # DHCP and DNS from the inside.
        answer = subprocess.run(["dig", "+short", "+time=5", "@192.168.1.1", "kvguard.home.arpa"], capture_output=True, text=True)
        assert answer.returncode == 0, answer.stdout + answer.stderr

        acceleration(con, token)
        backup(con, token)
        modules(con, token)

        # Rules are in force before the service runs, also after a restart.
        api("POST", "/system/power", {"action": "restart"}, token)
        time.sleep(10)
        os.truncate(W("serial.log"), 0)
        wait("the restart", lambda: "login:" in log(), 900)
        wait("the web interface after the restart", lambda: api("GET", "/setup")["required"] is False, 120)
        wait("the proxy after the restart", lambda: web() == "503", 60)
        con.login()
        code, out = con.run("systemctl is-active kvguard-rules")
        assert code == 0, out
        token = api("POST", "/session", {"username": "admin", "password": ADMIN})["token"]
        tunnels()

        # modules() broke Kubernetes. The firewall must not care.
        code, out = con.run("systemctl is-active kvguard-platform")
        assert code != 0, "Kubernetes still works, so this tests nothing"
        assert not api("GET", "/status", token=token).get("fault")
        assert subprocess.run(["ping", "-c", "3", "-W", "2", "-I", "kvguardlan", "10.0.2.2"]).returncode == 0, "no forwarding without Kubernetes"
        if args.updates:
            updates(con, token)
            con.login()
            hardened(con)
        attacked(con)
        code, out = con.run("journalctl -q -k --grep 'apparmor=.DENIED' --no-pager -o cat | grep -v unconfined | cut -c1-300 | sort | uniq -c | tail -20 | tee /tmp/denied; test ! -s /tmp/denied")
        assert code == 0, "AppArmor keeps services from working: " + out
        print("PASS", flush=True)
    except Exception:
        if Console.last and qemu.vm.poll() is None:
            try:
                Console.last.login()  # a restart may have ended the session
                # The start before this one is the trial that did not end well.
                for c in ("journalctl -b -1 -p warning -n 60 --no-pager", "journalctl -b -1 -u kvguardd -n 40 --no-pager",
                          "systemctl --failed --no-pager", "journalctl -b -p warning -n 60 --no-pager", "journalctl -b -u kvguardd -n 30 --no-pager"):
                    print("----", c, Console.last.run(c, 30)[1], flush=True)
            except Exception as e:
                print("no details:", e)
        raise
    finally:
        if qemu.vm.poll() is None:
            qemu.vm.terminate()
        sh("ip", "link", "del", "kvguardlan", check=False)


try:
    main()
except Exception as e:
    print("FAIL", type(e).__name__, e)
    if os.path.exists(W("serial.log")):
        print("---- console\n" + log()[-6000:])
    sys.exit(1)
