#!/usr/bin/env python3
"""Connects storage profiles to real servers for NFS, SMB, iSCSI and NVMe over TCP, which run
in a network of their own, so that they can go away. Needs root and a kernel with their
modules: test/storage/vm.sh runs it in a virtual machine.
    test/storage/run.py [nfs smb iscsi nvme ...]
"""
import http.client, json, os, pathlib, shutil, signal, socket, subprocess, sys, tempfile, time

program = os.environ.get("KVGUARD_STORAGE", "build/kvguard-storage")
nas, fw = "10.99.0.2", "10.99.0.1"
work = pathlib.Path(tempfile.mkdtemp(prefix="storage-"))
dir, run, config, sock = work / "dir", work / "run", work / "storage.json", work / "sock"
iqn, nqn = "iqn.2026-01.test:apps", "nqn.2026-01.test:apps"
failed = 0


def sh(command, check=True):
    r = subprocess.run(command, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"{command}: {r.stdout}{r.stderr}")
    return r.stdout + r.stderr


def inside(command, check=True):
    return sh(f"nsenter --net=/run/netns/nas bash -c '{command}'", check)


def ok(what, good, more=""):
    global failed
    print(time.strftime("%M:%S ") + ("ok    " if good else "WRONG ") + what + (f": {more}" if not good else ""), flush=True)
    if not good:
        print("      " + "\n      ".join(sh("dmesg | tail -n 8").splitlines()), flush=True)
    failed += not good


def ask(method, path):
    c = http.client.HTTPConnection("storage", timeout=90)
    c.sock = socket.socket(socket.AF_UNIX)
    c.sock.settimeout(90)
    c.sock.connect(str(sock))
    c.request(method, path)
    r = c.getresponse()
    return r.status, r.read().decode()


def state(id):
    return next((s for s in json.loads(ask("GET", "/")[1]) if s["id"] == id), {"state": "", "disks": []})


def until(what, test, seconds=60):
    end = time.time() + seconds
    while True:
        try:
            if test():
                return ok(what, True)
        except (OSError, StopIteration, KeyError, IndexError):
            pass
        if time.time() > end:
            return ok(what, False, ask("GET", "/")[1])
        time.sleep(0.3)


profiles, daemon = {}, None


def configure():
    config.write_text(json.dumps({"profiles": list(profiles.values())}))
    daemon.send_signal(signal.SIGHUP)


def start():
    global daemon
    daemon = subprocess.Popen([program, "-config", config, "-socket", sock, "-dir", dir, "-state", work / "state", "-run", run])
    end = time.time() + 20
    while time.time() < end:
        try:
            return ask("GET", "/")
        except OSError:
            time.sleep(0.2)
    raise SystemExit("it does not start")


def stop():
    daemon.terminate()
    daemon.wait(90)


def disk(n, workload, path, **more):
    return {"id": f"{n:08d}-0000-4000-8000-000000000000", "workload": workload, "path": path, **more}


def at(id, n):
    return dir / "disks" / id / f"{n:08d}-0000-4000-8000-000000000000"


def ready(id, n):
    return next(d for d in state(id)["disks"] or [] if d["id"].startswith(f"{n:08d}")).get("ready")


def test(settings):
    r = subprocess.run([program, "-dir", dir, "-state", work / "state", "-run", run, "test"], input=json.dumps({"id": "test", "settings": settings}), capture_output=True, text=True)
    return json.loads(r.stdout) if r.stdout else {"ok": False, "message": r.stderr}


def network():
    sh("ip link set lo up; ip netns add nas; ip link add fw0 type veth peer name nas0 netns nas; ip link set fw0 up")
    sh(f"ip addr add {fw}/24 dev fw0")
    inside(f"ip link set lo up; ip link set nas0 up; ip addr add {nas}/24 dev nas0")
    sh(f"truncate -s 3G {work}/files.img; mkfs.ext4 -q {work}/files.img; mkdir -p /srv/nas; mount -o loop {work}/files.img /srv/nas; mkdir -p /srv/nas/apps /srv/nas/media /srv/nas/other /srv/nas/smb; chmod 777 /srv/nas/smb")


def away(on):
    sh(f"ip link set fw0 {'down' if on else 'up'}")


def nfs():
    pathlib.Path("/etc/exports").write_text(f"/srv/nas/apps {fw}(rw,sync,no_subtree_check,no_root_squash)\n/srv/nas/media {fw}(rw,sync,no_subtree_check)\n/srv/nas/other 10.1.1.1(rw,no_subtree_check)\n")
    # Version 4 also exports the directories above, which the file system of the virtual
    # machine cannot do. So the server has a root of its own.
    root = work / "nas"
    script = work / "nfs.sh"
    script.write_text(f"""set -e
mkdir -p {root}; mount -t tmpfs tmpfs {root}; cd {root}
mkdir -p usr etc proc sys dev run tmp srv/nas var/lib/nfs/v4recovery
for d in bin sbin lib lib64; do ln -s usr/$d $d; done
for d in usr proc sys dev srv/nas; do mount --rbind /$d $d; done
cp -a /etc/. etc/ 2>/dev/null || true
touch var/lib/nfs/etab var/lib/nfs/rmtab
chroot . bash -ec 'mount -t nfsd nfsd /proc/fs/nfsd; echo 10 > /proc/fs/nfsd/nfsv4leasetime; echo 10 > /proc/fs/nfsd/nfsv4gracetime; rpcbind -w; rpc.mountd; exportfs -ra; rpc.nfsd 4'
""")
    sh(f"nsenter --net=/run/netns/nas bash {script}")
    share("nfs", {"type": "nfs", "server": nas, "share": "/srv/nas/apps"}, "/srv/nas/apps")
    v3 = test({"name": "x", "type": "nfs", "server": nas, "share": "/srv/nas/apps", "nfsVersion": "3"})
    ok("NFS version 3", v3["ok"], v3)
    other = test({"name": "x", "type": "nfs", "server": nas, "share": "/srv/nas/other"})
    ok("an export for somebody else is refused", not other["ok"] and "NFS" not in other["message"], other)
    print("      " + other["message"])
    # Root is another user there, as on most systems.
    profiles["squash"] = {"id": "squash", "settings": {"name": "squash", "type": "nfs", "server": nas, "share": "/srv/nas/media"}, "disks": [disk(50, "gonzo", "/downloads")]}
    configure()
    until("a share that refuses root says so", lambda: "may not write" in state("squash")["message"])
    sh("chmod 777 /srv/nas/media")
    until("and works once it may write", lambda: ready("squash", 50))
    (at("squash", 50) / "a").write_text("1")
    ok("files there belong to nobody", (at("squash", 50) / "a").stat().st_uid == 65534)
    profiles["squash"]["disks"].append(disk(51, "vm", "data", machine=True, sizeGb=1))
    configure()
    until("a virtual machine needs root there", lambda: any("no_root_squash" in d.get("message", "") for d in state("squash")["disks"]))
    del profiles["squash"]


def smb():
    conf = work / "smb.conf"
    conf.write_text(f"[global]\nserver role = standalone server\nsmb encrypt = required\nlog file = {work}/smb.log\npid directory = {work}\nlock directory = {work}/smb\nstate directory = {work}/smb\ncache directory = {work}/smb\nprivate dir = {work}/smb\nncalrpc dir = {work}/smb/n\ndisable netbios = yes\nload printers = no\n[apps]\npath = /srv/nas/smb\nread only = no\n")
    (work / "smb").mkdir()
    sh("useradd -M nasuser", False)
    sh(f"(echo secret; echo secret) | smbpasswd -c {conf} -s -a nasuser")
    inside(f"smbd -D -s {conf}")
    settings = {"type": "smb", "server": nas, "share": "apps", "username": "nasuser", "password": "secret"}
    wrong = test(settings | {"name": "x", "password": "wrong"})
    ok("a wrong password is refused", not wrong["ok"] and "password" in wrong["message"], wrong)
    none = test(settings | {"name": "x", "share": "none"})
    ok("a share that is not there", not none["ok"] and "no share" in none["message"], none)
    share("smb", settings, "/srv/nas/smb")
    ok("no password stays behind", not list(run.glob("smb-*")))


def iscsi():
    sh("modprobe iscsi_target_mod; modprobe target_core_file; modprobe iscsi_tcp; mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config")
    c = pathlib.Path("/sys/kernel/config/target")
    lun("iscsi", {"type": "iscsi", "server": nas, "target": iqn, "username": "chapuser", "password": "chapsecret12"}, lambda name: [
        # It reads the name of this machine only when it starts, as it does here for its first use.
        sh("mkdir -p /run/lock/iscsi; iscsid"),
        sh(f"mkdir -p {c}/core/fileio_0/apps; echo fd_dev_name={work}/lun.img,fd_dev_size={2 << 30} > {c}/core/fileio_0/apps/control; echo 1 > {c}/core/fileio_0/apps/enable"),
        inside(f"set -e; t={c}/iscsi/{iqn}/tpgt_1; mkdir -p $t/lun/lun_0 $t/acls/{name}/lun_0; ln -s {c}/core/fileio_0/apps $t/lun/lun_0/x; ln -s $t/lun/lun_0 $t/acls/{name}/lun_0/x; mkdir $t/np/{nas}:3260; echo 1 > $t/attrib/authentication; echo -n chapuser > $t/acls/{name}/auth/userid; echo -n chapsecret12 > $t/acls/{name}/auth/password; echo 1 > $t/enable"),
    ])


def nvme():
    sh("modprobe nvmet-tcp; modprobe nvme-tcp; mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config")
    c = pathlib.Path("/sys/kernel/config/nvmet")
    lun("nvme", {"type": "nvme-tcp", "server": nas + ":4420", "target": nqn}, lambda name: [
        inside(f"set -e; s={c}/subsystems/{nqn}; mkdir $s {c}/hosts/{name}; ln -s {c}/hosts/{name} $s/allowed_hosts/{name}; mkdir $s/namespaces/1; echo -n {work}/lun.img > $s/namespaces/1/device_path; echo 1 > $s/namespaces/1/buffered_io; echo 1 > $s/namespaces/1/enable; p={c}/ports/1; mkdir $p; echo tcp > $p/addr_trtype; echo ipv4 > $p/addr_adrfam; echo {nas} > $p/addr_traddr; echo 4420 > $p/addr_trsvcid; ln -s $s $p/subsystems/{nqn}"),
    ])


def share(id, settings, there):
    """What NFS and SMB have in common."""
    there = pathlib.Path(there)
    v = test(settings | {"name": "x"})
    ok(f"{id}: the test works", v["ok"], v)
    ok(f"{id}: and leaves nothing there", not list(there.iterdir()))
    (there / "films").mkdir()
    (there / "films" / "a").write_text("film")
    os.symlink("/etc", there / "link")
    profiles[id] = {"id": id, "settings": settings | {"name": id}, "disks": [
        disk(1, "gonzo", "/downloads"), disk(2, "gonzo", "/media", folder="films"), disk(3, "web", "data", machine=True, sizeGb=1),
        disk(4, "gonzo", "/none", folder="none"), disk(5, "gonzo", "/link", folder="link"), disk(6, "off", "/x", off=True)]}
    configure()
    until(f"{id}: the disks are ready", lambda: ready(id, 1) and ready(id, 2) and ready(id, 3))
    s = state(id)
    ok(f"{id}: one without its folder is not", not ready(id, 4) and "no folder none" in json.dumps(s), s)
    ok(f"{id}: nor a link to the firewall itself", not ready(id, 5) and not (at(id, 5) / "passwd").exists())
    (at(id, 1) / "file").write_text("hello")
    ok(f"{id}: files are on the NAS", (there / "kuvryn-guard/gonzo/downloads/file").read_text() == "hello")
    ok(f"{id}: a folder that exists", (at(id, 2) / "a").read_text() == "film")
    ok(f"{id}: a disk of a virtual machine", (at(id, 3) / "disk.img").stat().st_size == 1 << 30)
    ok(f"{id}: nothing for what is off", not (there / "kuvryn-guard/off").exists())
    flags = sh(f"findmnt -no VFS-OPTIONS {at(id, 1)}")
    ok(f"{id}: no devices and no setuid", "nosuid" in flags and "nodev" in flags, flags)
    generation = s["disks"][0]
    # Another name, as on the firewall, and a larger disk.
    profiles[id]["disks"][0]["workload"] = "gonzo2"
    profiles[id]["disks"] = profiles[id]["disks"][:3]
    profiles[id]["disks"][2]["sizeGb"] = 2
    configure()
    until(f"{id}: a disk grows", lambda: (at(id, 3) / "disk.img").stat().st_size == 2 << 30)
    ok(f"{id}: another name keeps the files", (at(id, 1) / "file").read_text() == "hello")
    stop()
    start()
    until(f"{id}: it takes over after a restart", lambda: ready(id, 1))
    ok(f"{id}: without a new mount", {d["id"]: d["generation"] for d in state(id)["disks"]}[generation["id"]] == generation["generation"], (generation, state(id)))
    away(True)
    until(f"{id}: it says that the NAS is away", lambda: state(id)["state"] == "fault" and "does not answer" in state(id)["message"], 90)
    t = time.time()
    state(id)
    ok(f"{id}: and answers at once itself", time.time() - t < 1)
    ok(f"{id}: disks stay meanwhile", ready(id, 1))
    away(False)
    until(f"{id}: it comes back", lambda: state(id)["state"] == "running", 90)
    ok(f"{id}: with its files", (at(id, 1) / "file").read_text() == "hello")
    profiles[id]["disks"] = []
    configure()
    until(f"{id}: disks without use are unmounted", lambda: not os.path.ismount(at(id, 1)))
    until(f"{id}: and still listed", lambda: len(state(id)["disks"]) == 2)
    ok(f"{id}: their files stay", (there / "kuvryn-guard/gonzo/downloads/file").exists())
    code, text = ask("DELETE", f"/{id}/{disk(1, '', '')['id']}")
    ok(f"{id}: a disk is deleted", code == 200 and not (there / "kuvryn-guard/gonzo").exists(), text)
    until(f"{id}: completely", lambda: not list((there / "kuvryn-guard").glob(".deleted-*")))
    ok(f"{id}: the folder of the user stays", (there / "films/a").exists())
    del profiles[id]
    configure()
    until(f"{id}: nothing is left without the profile", lambda: str(dir / "profiles" / id) not in pathlib.Path("/proc/mounts").read_text())


def lun(id, settings, serve):
    """What iSCSI and NVMe have in common."""
    image = work / "lun.img"
    image.unlink(missing_ok=True)
    sh(f"truncate -s 2G {image}")
    wrong = test(settings | {"name": "x"})
    ok(f"{id}: the test says when nobody is there", not wrong["ok"], wrong)
    print("      " + wrong["message"])
    uuid = (work / "state/identity").read_text()
    serve("iqn.2026-12.io.github.azrtydxb:kvguard-" + uuid[-12:] if id == "iscsi" else "nqn.2014-08.org.nvmexpress:uuid:" + uuid)
    v = test(settings | {"name": "x"})
    ok(f"{id}: the test finds the target", v["ok"], v)
    other = test(settings | {"name": "x", "target": settings["target"] + "2"})
    ok(f"{id}: and not another one", not other["ok"], other)
    profiles[id] = {"id": id, "settings": settings | {"name": id}, "disks": [disk(1, "gonzo", "/downloads"), disk(3, "web", "data", machine=True, sizeGb=1)]}
    configure()
    until(f"{id}: the disks are ready", lambda: ready(id, 1) and ready(id, 3))
    print("      " + str(state(id).get("initiator")))
    (at(id, 1) / "file").write_text("hello")
    first = state(id)["disks"][0]["generation"]
    stop()
    start()
    until(f"{id}: it takes over after a restart", lambda: ready(id, 1))
    ok(f"{id}: without a new mount", state(id)["disks"][0]["generation"] == first)
    # Something holds it, like a container does in a place of its own.
    user = subprocess.Popen(["unshare", "-m", "--propagation", "private", "sh", "-c", f"cd {at(id, 1)}; while sleep 1; do echo x >> log || exit; sync; done"], stderr=subprocess.DEVNULL)
    time.sleep(3)
    away(True)
    until(f"{id}: it says that the NAS is away", lambda: state(id)["state"] == "fault", 60)
    print("      " + state(id)["message"])
    until(f"{id}: what uses it is not blocked for ever", lambda: user.poll() is not None or not ready(id, 1), 200)
    away(False)
    user.kill()
    until(f"{id}: it comes back by itself", lambda: ready(id, 1) and state(id)["state"] == "running", 120)
    ok(f"{id}: as another mount", state(id)["disks"][0]["generation"] != first)
    ok(f"{id}: with its files", (at(id, 1) / "file").read_text() == "hello")
    del profiles[id]
    configure()
    until(f"{id}: the disk is let go", lambda: state(id)["state"] == "" and not sh("lsblk -dno NAME | grep -E '^(sd|nvme)'", False))
    # Another profile does not take it, and nobody formats it.
    profiles["second"] = {"id": "second", "settings": settings | {"name": "second"}, "disks": []}
    configure()
    until(f"{id}: another profile does not touch its data", lambda: "not empty" in state("second").get("message", ""))
    del profiles["second"]
    configure()
    until(f"{id}: and lets go", lambda: not sh("lsblk -dno NAME | grep -E '^(sd|nvme)'", False))


network()
config.write_text('{"profiles":[]}')
start()
try:
    for what in sys.argv[1:] or ["nfs", "smb", "iscsi", "nvme"]:
        {"nfs": nfs, "smb": smb, "iscsi": iscsi, "nvme": nvme}[what]()
finally:
    config.unlink()
    stop()
ok("nothing is left", "/dir/" not in sh(f"grep {work}/dir /proc/mounts", False))
print(f"{failed} wrong" if failed else "all good")
sys.exit(failed > 0)
