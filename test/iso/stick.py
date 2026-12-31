#!/usr/bin/env python3
"""Starts an ISO as a person does: written to a USB stick much larger than the
ISO, with its own boot menu, on UEFI and on BIOS. On BIOS it also installs from
the stick to an NVMe disk, and starts the result. run.py tests the rest.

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
    def __init__(self, name, *extra, uefi=False, stick=True):
        self.name, self.log = name, W(name + ".log")
        for f in (self.log, W("monitor"), W("serial")):
            if os.path.exists(f):
                os.remove(f)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "3072", "-display", "none", "-nic", "user,model=e1000e,restrict=on", "-nic", "user,model=igb,restrict=on",
               "-drive", f"file={W('disk.qcow2')},if=none,id=disk", "-device", "nvme,drive=disk,serial=disk,bootindex=2",
               "-chardev", f"socket,id=ser,path={W('serial')},server=on,wait=off,logfile={self.log}", "-serial", "chardev:ser", "-monitor", f"unix:{W('monitor')},server=on,wait=off", *extra]
        if SLOW == 1:
            cmd += ["-enable-kvm"]
        if stick:
            cmd += ["-device", "qemu-xhci", "-drive", f"file={W('stick.img')},format=raw,if=none,id=stick", "-device", "usb-storage,drive=stick,removable=on,bootindex=1"]
        if uefi:
            shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", W("vars.fd"))
            cmd += ["-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd", "-drive", f"if=pflash,format=raw,file={W('vars.fd')}"]
        self.p = subprocess.Popen(cmd)
        while not os.path.exists(W("monitor")) and self.p.poll() is None:
            time.sleep(0.2)
        time.sleep(1)

    def __enter__(self):
        return self

    def __exit__(self, failed, *_):
        self.p.kill()
        self.p.wait()
        if failed:
            print(f"--- end of the console of {self.name}\n{self.text()[-4000:]}", flush=True)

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
    vm.wait("question for the keyboard", "Configure the keyboard", 240, press=("home", "down", "ret") if vm.name == "uefi" else (*"serial", "ret"))
    vm.type("\r")
    vm.wait("question for the password", "Set up users and passwords", 240)


with VM("uefi", uefi=True) as vm:
    # An Enter that comes before the other keys starts the first entry, which is silent here.
    vm.wait("menu", "executed automatically in", 60)
    questions(vm)
    print("starts from a USB stick with UEFI", flush=True)
with VM("bios") as vm:
    questions(vm)
    print("starts from a USB stick with BIOS", flush=True)

for f in ("vmlinuz", "initrd.gz"):
    subprocess.run(["xorriso", "-osirrox", "on", "-indev", args.iso, "-extract", "/install.amd/" + f, W(f)], check=True, stderr=subprocess.DEVNULL)
answers = ["file=/cdrom/ngfw/preseed.cfg", "auto=true", "priority=critical", "DEBIAN_FRONTEND=text",
           "passwd/root-password=install-test-root", "passwd/root-password-again=install-test-root", "partman-auto/disk=/dev/nvme0n1", "keyboard-configuration/xkb-keymap=be",
           "partman-partitioning/confirm_write_new_label=true", "partman/choose_partition=finish",
           "partman/confirm=true", "partman/confirm_nooverwrite=true", "---", "console=ttyS0,115200"]
with VM("install", "-kernel", W("vmlinuz"), "-initrd", W("initrd.gz"), "-append", " ".join(answers), "-no-reboot") as vm:
    end = time.time() + 720 * SLOW
    while vm.p.poll() is None:
        if "!! ERROR" in vm.text() or time.time() > end:
            raise RuntimeError("the installation from the stick fails or does not end")
        time.sleep(5)
with VM("installed", stick=False) as vm:
    vm.wait("setup code on the login screen", r"first sign-in: (\w+)", 600)
    for answer in ("\nroot\n", "install-test-root\n", "grep XKBLAYOUT /etc/default/keyboard; grep keyboard /etc/ngfw/ngfw.conf; dumpkeys -C /dev/tty1 | grep 'keycode  *16 ='\n"):
        vm.type(answer)
        time.sleep(5)
    vm.wait("Belgian keyboard", r'XKBLAYOUT="?be"?\s+keyboard be;?\s+keycode +16 = \+?a\b', 30)
print("installs from a USB stick and starts with BIOS", flush=True)
os.remove(W("stick.img"))
