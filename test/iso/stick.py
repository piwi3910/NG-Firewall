#!/usr/bin/env python3
"""Starts an ISO as a person does: written to a USB stick much larger than the
ISO, with its own boot menu, on UEFI with Secure Boot and on BIOS. It also
installs from the stick, with UEFI to an NVMe disk, and starts the result. run.py tests the rest.

Needs qemu, UEFI firmware (package ovmf) and xorriso. Only for amd64.
"""
import argparse, os, re, shutil, socket, subprocess, time

ap = argparse.ArgumentParser()
ap.add_argument("iso")
ap.add_argument("--work", default="build/stick-test")
args = ap.parse_args()
os.makedirs(args.work, exist_ok=True)
W = lambda n: os.path.join(args.work, n)
SLOW = 1 if os.access("/dev/kvm", os.W_OK) else 6


class VM:
    def __init__(self, name, *extra, secure=None, stick=True):
        self.name, self.log = name, W(name + ".log")
        for f in (self.log, W("monitor"), W("serial")):
            if os.path.exists(f):
                os.remove(f)
        cmd = ["qemu-system-x86_64", "-machine", "q35,smm=on", "-cpu", "max", "-smp", "2", "-m", "3072", "-display", "none", "-nic", "user,model=e1000e,restrict=on", "-nic", "user,model=igb,restrict=on",
               "-drive", f"file={W('disk.qcow2')},if=none,id=disk", "-device", ("nvme,serial=disk" if secure is not None else "virtio-blk-pci") + ",drive=disk,bootindex=2",
               "-chardev", f"socket,id=ser,path={W('serial')},server=on,wait=off,logfile={self.log}", "-serial", "chardev:ser", "-monitor", f"unix:{W('monitor')},server=on,wait=off", *extra]
        if SLOW == 1:
            cmd += ["-enable-kvm"]
        if stick:
            cmd += ["-device", "qemu-xhci", "-drive", f"file={W('stick.img')},format=raw,if=none,id=stick", "-device", "usb-storage,drive=stick,removable=on,bootindex=1"]
        # None is BIOS. With Secure Boot, the firmware trusts only what Microsoft signed.
        if secure is not None:
            kind = ".ms" if secure else ""
            shutil.copy(f"/usr/share/OVMF/OVMF_VARS_4M{kind}.fd", W("vars.fd"))
            cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"] if secure else []
            cmd += ["-drive", f"if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M{kind}.fd", "-drive", f"if=pflash,format=raw,file={W('vars.fd')}"]
        self.p = subprocess.Popen(cmd)
        while not os.path.exists(W("monitor")) and self.p.poll() is None:
            time.sleep(0.2)
        time.sleep(1)

    def __enter__(self):
        return self

    def __exit__(self, failed, *_):
        if failed:
            print(f"--- screen of {self.name}\n{self.screen()}", flush=True)
            print(f"--- end of the console of {self.name}\n{self.text()[-4000:]}", flush=True)
        self.p.kill()
        self.p.wait()

    def text(self):
        b = open(self.log, "rb").read().decode(errors="replace") if os.path.exists(self.log) else ""
        return re.sub(r"\x1b(\[[0-9;?]*[a-zA-Z]|[()][A-Z0-9])", "", b)

    def keys(self, *keys):
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(W("monitor"))
            for k in keys:
                s.sendall(f"sendkey {k}\n".encode())
                time.sleep(0.15)

    def type(self, text):
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(W("serial"))
            s.sendall(text.encode())
            time.sleep(2)

    def ask(self, command):
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(W("monitor"))
            s.settimeout(3)
            s.sendall(command.encode() + b"\n")
            out = b""
            try:
                while b := s.recv(65536):
                    out += b
            except TimeoutError:
                pass
        return out.decode(errors="replace")

    def screen(self):
        """The text on the screen, which only BIOS keeps as text."""
        try:
            cells = re.findall(r"0x([0-9a-f]{2})\b", self.ask("xp /4000xb 0xb8000").split("0xb8000", 1)[-1])
            return "\n".join("".join(chr(int(c, 16)) if 32 <= int(c, 16) < 127 else " " for c in cells[n:n + 160:2]).rstrip() for n in range(0, 4000, 160))
        except OSError as e:
            return str(e)

    def lit(self):
        """The part of the screen that is not black."""
        self.ask(f"screendump {os.path.abspath(W('screen.ppm'))}")
        time.sleep(1)
        b = open(W("screen.ppm"), "rb").read().split(b"\n", 3)[3]
        return sum(x > 60 for x in b) / len(b)

    def root(self, command):
        """What a command says, for root on the serial console."""
        if not getattr(self, "in_", False):
            self.in_ = True
            for answer in "\nroot\n", "install-test-root\n":
                self.type(answer)
                time.sleep(5)
        start = len(self.text())
        self.type(f"echo BE''GIN; {command}; echo EN''D\n")
        for _ in range(30):
            if m := re.search(r"BEGIN\s*\n(.*?)END\b", self.text()[start:], re.S):
                return m[1]
            time.sleep(1)
        raise RuntimeError(f"{self.name}: no answer to {command}")

    def wait(self, what, pattern, seconds, press=()):
        end = time.time() + seconds * SLOW
        while time.time() < end:
            if m := re.search(pattern, self.text()):
                return m
            if self.p.poll() is not None:
                raise RuntimeError(f"{self.name}: the machine stopped before {what}")
            # The menu says nothing on the serial console, so press until Linux does.
            if press and "Linux version" not in self.text():
                self.keys(*press)
            time.sleep(2)
        raise RuntimeError(f"{self.name}: no {what}")


subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", W("disk.qcow2"), "16G"], check=True)
shutil.copy(args.iso, W("stick.img"))
os.truncate(W("stick.img"), 64 * 10**9)

def questions(vm):
    """The questions of a new installation, in their order."""
    vm.wait("question for the keyboard", "Configure the keyboard", 240, press=("home", "down", "ret") if vm.name == "stick-uefi" else (*"serial", "ret"))
    vm.type("\r")
    vm.wait("question for the password", "Set up users and passwords", 240)


def install(name, secure):
    """Installs from the stick. The answers replace the menu, so this has no Secure Boot."""
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", W("disk.qcow2"), "16G"], check=True)
    answers = ["file=/cdrom/kvguard/preseed.cfg", "auto=true", "priority=critical", "DEBIAN_FRONTEND=text", "keyboard-configuration/xkb-keymap=be",
               "passwd/root-password=install-test-root", "passwd/root-password-again=install-test-root", "partman-auto/disk=/dev/" + ("vda" if secure is None else "nvme0n1"),
               "partman-partitioning/confirm_write_new_label=true", "partman/choose_partition=finish",
               "partman/confirm=true", "partman/confirm_nooverwrite=true", "---", "console=tty0", "console=ttyS0,115200"]
    with VM(name, "-kernel", W("vmlinuz"), "-initrd", W("initrd.gz"), "-append", " ".join(answers), "-no-reboot", secure=secure) as vm:
        end = time.time() + 720 * SLOW
        while vm.p.poll() is None:
            if "!! ERROR" in vm.text() or time.time() > end:
                raise RuntimeError("the installation from the stick fails or does not end")
            time.sleep(5)


def works(vm):
    """The installed firewall started, and its screen shows it."""
    vm.wait("setup code on the login screen", r"first sign-in: (\w+)", 300)
    out = vm.root("cat /proc/cmdline /proc/fb; lsmod | grep -E '^(drm|bochs)'; dmesg | grep -i 'secure boot'; efibootmgr 2>/dev/null; grep XKBLAYOUT /etc/default/keyboard; dumpkeys -C /dev/tty1 | grep -E 'keycode +16 ='; grep keyboard /etc/kvguard/kvguard.conf; dpkg -l | grep -E 'shim|grub' | cut -c1-70")
    print(out, flush=True)
    assert "bochs" not in out and "nomodeset" in out, "a graphics driver runs"
    assert vm.lit() > 0.002, "the screen is black"
    assert re.search(r'XKBLAYOUT="?be', out) and re.search(r"16 = \+?a\b", out) and "keyboard be" in out, "not the keyboard of the installer"
    return out


for f in ("vmlinuz", "initrd.gz"):
    subprocess.run(["xorriso", "-osirrox", "on", "-indev", args.iso, "-extract", "/install.amd/" + f, W(f)], check=True, stderr=subprocess.DEVNULL)

with VM("stick-uefi", secure=True) as vm:
    # An Enter that comes before the other keys starts the first entry, which is silent here.
    vm.wait("menu", "executed automatically in", 60)
    assert "installed firewall" not in vm.text()
    questions(vm)
print("starts from a USB stick with Secure Boot", flush=True)
install("install-uefi", False)
with VM("installed-uefi", stick=False, secure=True) as vm:
    assert "ecure boot enabled" in works(vm)
print("installs from a USB stick and starts with Secure Boot", flush=True)
with VM("both", secure=True) as vm:
    vm.wait("menu", "Start the installed firewall", 60)
    works(vm)
print("the stick starts the installed firewall", flush=True)

with VM("stick-bios") as vm:
    questions(vm)
print("starts from a USB stick with BIOS", flush=True)
install("install-bios", None)
with VM("installed-bios", stick=False) as vm:
    works(vm)
print("installs from a USB stick and starts with BIOS", flush=True)
os.remove(W("stick.img"))
