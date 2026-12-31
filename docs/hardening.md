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
- SSH takes only modern encryption and passes nothing on, and users of the firewall get
  its command line instead of a shell.
- Entries of the boot menu cannot be changed at the console. If the firewall does not
  start at all, start the ISO and choose "Rescue an installed system". Whoever can do
  that at the machine can change it, because the disk is not encrypted.

`packaging/files/harden` does this at the installation and again in every update. To
change a program by hand all the same, use `mount -o remount,rw,bind /usr`. The next
update does not keep such changes if a package brings the file again.
