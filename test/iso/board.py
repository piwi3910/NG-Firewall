#!/usr/bin/env python3
"""Starts the system of the board images on an emulated ARM machine, and checks
what the boards add: starting through U-Boot from a card, using all of the card,
passwords from a file on it, and keys of its own. What the firewall does is
tested with the ISO.

  test/iso/board.py build/boards/system.img --uboot /usr/lib/u-boot/qemu_arm64/u-boot.bin
  test/iso/board.py build/kuvryn-guard-VERSION-raspberry-pi.img --raspberry-pi

The second starts a real image on an emulated Raspberry Pi 3, up to the login
screen. The first stages of the real board are not emulated.
Needs qemu, mtools, and to run as root.
"""
import argparse, http.client, json, os, re, socket, ssl, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument("image")
ap.add_argument("--uboot")
ap.add_argument("--raspberry-pi", action="store_true")
ap.add_argument("--work", default="build/board-test")
ap.add_argument("--minutes", type=int, default=25, help="how long one step may take")
args = ap.parse_args()
os.makedirs(args.work, exist_ok=True)
W = lambda n: os.path.join(args.work, n)
FAT = W("card.img") + "@@16M"
ROOT, ADMIN = "board-test: root=1", "board-test-admin"


def log():
    b = open(W("serial.log"), "rb").read().decode(errors="replace")
    return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", b)


def wait(what, f, minutes=None):
    start = time.time()
    while time.time() < start + (minutes or args.minutes) * 60:
        if vm.poll() is not None:
            raise RuntimeError(f"the machine stopped, waiting for {what}")
        try:
            if r := f():
                print(f"{what}: {time.time() - start:.0f} seconds", flush=True)
                return r
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(1)
    raise RuntimeError("timed out waiting for " + what)


def api(method, path, body=None, token=None):
    c = http.client.HTTPSConnection("127.0.0.1", 18443, timeout=120, context=ssl._create_unverified_context())
    h = {"Content-Type": "application/json"} | ({"Authorization": "Bearer " + token} if token else {})
    c.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    data = r.read()
    if r.status >= 300:
        raise RuntimeError(f"{method} {path}: {r.status} {data[:300]}")
    return json.loads(data) if data else None


def start(*machine):
    global vm
    open(W("serial.log"), "wb").close()
    vm = subprocess.Popen(["qemu-system-aarch64", *machine, "-display", "none", "-chardev",
                           f"socket,id=ser,path={W('serial')},server=on,wait=off,logfile={W('serial.log')},logappend=on"])


class Console:
    def __init__(self):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(W("serial"))
        self.n = 0
        threading.Thread(target=self.drain, daemon=True).start()

    def drain(self):
        while self.s.recv(65536):
            pass

    def login(self):
        for _ in range(6):
            time.sleep(3)
            at = len(log())
            self.s.sendall(b"root\n")
            try:
                wait("the password prompt", lambda: "assword:" in log()[at:], 1)
                break
            except RuntimeError:
                pass
        self.s.sendall(ROOT.encode() + b"\n")
        time.sleep(5)
        self.run("true")

    def run(self, cmd):
        self.n += 1
        self.s.sendall(f"echo BEGIN''{self.n}=; {cmd}; echo END''{self.n}=$?\n".encode())
        m = wait(cmd, lambda: re.search(rf"END{self.n}=(\d+)", log()), 5)
        out = log()[:m.start()]
        return int(m[1]), out[out.rfind(f"BEGIN{self.n}=") + len(f"BEGIN{self.n}="):].strip()

    def check(self, cmd):
        code, out = self.run(cmd)
        assert code == 0, f"{cmd}: {out}"
        return out


def raspberry_pi():
    for f in ("u-boot.bin", "bcm2837-rpi-3-b.dtb"):
        subprocess.run(["mcopy", "-n", "-i", FAT, "::/" + f, W(f)], check=True)
    # The console is the second serial port of the board.
    start("-M", "raspi3b", "-kernel", W("u-boot.bin"), "-dtb", W("bcm2837-rpi-3-b.dtb"),
          "-drive", f"if=sd,format=raw,file={W('card.img')}", "-serial", "null", "-serial", "chardev:ser")
    wait("the login screen", lambda: "login:" in log())


def whole_system():
    # What a person writes in the file on the card, from Windows for instance.
    subprocess.run(["mcopy", "-n", "-i", FAT, "::/kvguard-setup.txt", W("setup.txt")], check=True)
    text = open(W("setup.txt")).read().replace("admin-password=", "admin-password=" + ADMIN).replace("root-password=", "root-password=" + ROOT)
    open(W("setup.txt"), "w", newline="\r\n").write(text)
    subprocess.run(["mcopy", "-o", "-i", FAT, W("setup.txt"), "::/kvguard-setup.txt"], check=True)

    machine = ["-M", "virt", "-cpu", "cortex-a72", "-smp", "4", "-m", "2048", "-bios", args.uboot,
               "-drive", f"if=virtio,format=raw,file={W('card.img')}", "-serial", "chardev:ser",
               # With one port, that port is the inside and asks for an address.
               "-netdev", "user,id=n,hostfwd=tcp:127.0.0.1:18443-:4443", "-device", "virtio-net-pci,netdev=n"]
    start(*machine)
    wait("U-Boot", lambda: "U-Boot 20" in log())
    wait("the login screen", lambda: " login:" in log())
    wait("the administrator's password from the card", lambda: api("GET", "/setup")["required"] is False)
    token = api("POST", "/session", {"username": "admin", "password": ADMIN})["token"]
    st = api("GET", "/status", token=token)
    assert not st.get("fault"), st
    con = Console()
    con.login()
    size = int(con.check("findmnt -bno SIZE /var/log"))
    assert size > 6e9, f"the data does not get the rest of the card: {size}"
    s = api("GET", "/status/updates", token=token)
    assert s["supported"] and [x["name"] for x in s["systems"]] == ["a"], s
    con.check("test -s /etc/ssh/ssh_host_ed25519_key && test $(wc -c </etc/machine-id) = 33")
    setup = con.check("cat /boot/efi/kvguard-setup.txt")
    assert "board-test" not in setup and "admin-password: set" in setup and "root-password: set" in setup, setup
    assert "ext4" in con.check("findmnt -no FSTYPE /") and "ext4" in con.check("findmnt -no FSTYPE /var/lib/kvguard")
    con.check("kvguard show configuration | grep inside")
    con.check("systemctl is-active kvguard-rules kvguardd ssh systemd-networkd fake-hwclock-save.timer || true; systemctl is-active kvguardd ssh")
    failed = con.run("systemctl --failed --no-legend --plain")[1]
    assert not re.search(r"\.(service|mount|timer)\s", failed), "failed units: " + failed
    # A new kernel brings its device trees along.
    con.check("mkdir -p /boot/efi/dtb/x && t=$(find /usr/lib/linux-image-$(uname -r) -name bcm2711-rpi-4-b.dtb) && echo old >/boot/efi/dtb/x/bcm2711-rpi-4-b.dtb && "
              "/usr/lib/kvguard/update-confirmed.d/board && cmp $t /boot/efi/dtb/x/bcm2711-rpi-4-b.dtb && rm -r /boot/efi/dtb/x")
    keys = con.check("cat /etc/ssh/ssh_host_ed25519_key.pub /etc/machine-id")

    # The boot loader must be able to note a trial on this kind of disk, or an
    # update could not be undone. A system that does not exist counts as failed.
    con.check("grub-editenv /var/lib/kvguard/boot/grub/grubenv set trial=none")
    con.s.sendall(b"systemctl reboot\n")
    time.sleep(15)
    os.truncate(W("serial.log"), 0)
    wait("the restart", lambda: " login:" in log())
    wait("the web interface after the restart", lambda: api("GET", "/setup")["required"] is False)
    con.login()
    con.check("systemctl is-active kvguard-rules kvguardd")
    con.check("journalctl -b -u kvguard-boot | grep 'stopped or hung'")
    assert con.check("cat /etc/ssh/ssh_host_ed25519_key.pub /etc/machine-id") == keys


for f in os.listdir(args.work):
    os.remove(W(f))
subprocess.run(["cp", "--sparse=always", args.image, W("card.img")], check=True)
os.truncate(W("card.img"), 16 << 30)
vm = None
try:
    raspberry_pi() if args.raspberry_pi else whole_system()
    print("PASS", flush=True)
except Exception as e:
    print("FAIL", type(e).__name__, e, "\n---- console\n" + log()[-8000:])
    sys.exit(1)
finally:
    if vm and vm.poll() is None:
        vm.terminate()
        vm.wait()
