# Hardening

The installer puts only what the firewall uses on the disk, and takes away tools that
Debian adds, such as cron and its own network setup. In addition:

- `/usr` and `/boot` are read-only. Programs and the kernel only change with an update,
  in the system that does not run. Directories with logs, settings and data cannot hold
  programs that start.
- The kernel is locked: it loads only modules signed by Debian, and not even root can
  change it while it runs. Protocols and file systems that nobody uses here do not load.
- No program gives its user more rights, except two small ones that services need.
- Services run with as few rights as they can, in limits of systemd and AppArmor.
- Your containers, apps and virtual machines cannot take the memory, disk or connections that the firewall needs, and
  reach nothing of it without a policy. See [what an app cannot do](containers.md#what-an-app-cannot-do).
- Nobody can guess passwords quickly. After five wrong ones the firewall refuses an address
  for a while, also when the guesses come at the same time. Requests of strangers are
  refused before they can take up memory.
- SSH takes only modern encryption and passes nothing on, and users of the firewall get
  its command line instead of a shell. The terminal in the web interface is the same command line. It is
  no shell either, and refuses pages of other sites.
- Entries of the boot menu cannot be changed at the console. If the firewall does not
  start at all, start the ISO and choose "Rescue an installed system". Whoever can do
  that at the machine can change it, because the disk is not encrypted.

`packaging/files/harden` does this at the installation and again in every update. To
change a program by hand all the same, use `mount -o remount,rw,bind /usr`. The next
update does not keep such changes if a package brings the file again.

## How it is tested

- Every night CodeQL looks for weaknesses in our own code. The programs and libraries of
  others that we use are compared with the lists of known weaknesses.
- Every minor release compares the packages of Debian and the container images with the
  same kind of lists. The release fails when a fix exists that it lacks.
- It is also installed on a virtual machine and attacked from its own network: guessed
  passwords, floods of requests, files outside the web interface, forged headers, other
  websites, old encryption, and names with commands in them.
- Every change is tested for operations that work without signing in, and for text in
  settings that would end up as a command in the files of other programs.

To attack a test firewall yourself, run `test/security/attack.py ADDRESS PASSWORD --from
OTHER-ADDRESS` from the source code. Do not use it on a firewall that people need, because
it tries to overload it.

An administrator or operator who may change the configuration can also change where the
firewall sends something, such as the server of an alert, while the stored password stays.
So give the role operator only to people who may use those passwords.
