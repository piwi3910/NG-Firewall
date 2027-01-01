# Modules

Features that need much memory are modules: intrusion prevention, malware scanning, DNS filtering, the
[AI gateway](ai-gateway.md), your own containers, [virtual machines](virtual-machines.md) and the
[backup](vm-backup.md) of both. A module that the configuration does not use is off, and takes no memory or processor.
`show modules` and the page **Apps and modules › Modules** tell what runs and what it uses.

![The page Modules](images/gui/modules/modules.png)

Modules run in containers on K3s, a small
Kubernetes, and only while the configuration needs them. Kubernetes writes no
firewall rules, routes or addresses. The firewall starts and forwards without it.

When idle, K3s takes about 550 MB of memory and 4 % of one processor, measured on
an amd64 virtual machine installed from the ISO. Of the memory, 260 MB always stays
in use. The rest is mostly its program file, which Linux drops when something else
needs the room. Intrusion prevention adds 450 to 700 MB, and malware scanning 1 to 2 GB. Backups of containers and machines add about 165 MB, and more while one runs. On a board with 2 GB of
memory or less, leave modules and containers off: nothing of this runs then.

Each module is a Debian package with its image inside, so it can be updated or
taken back on its own, see [Updates](updates.md#modules). The packages come from `packaging/build-modules.sh`.
