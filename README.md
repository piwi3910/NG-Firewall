# NG Firewall

A next generation firewall on standard Debian 13, for amd64 and arm64. A React
web interface and a command line in the style of Cisco and Juniper both use one
API, described in [api/openapi.yaml](api/openapi.yaml).

**Status: early development.** The first milestone covers zones, policies,
shared address objects, NAT, VLANs, bridges, PPPoE, static routes, DHCP, DNS and
time, then intrusion prevention and containers. VPN and routing protocols come
later. Do not rely on it to protect a network yet.

## Try it

Each [build](https://github.com/piwi3910/NG-Firewall/actions) makes an installer
ISO for both processors. Write it to a USB stick or start a virtual machine with
it. **It erases the disk you choose.** Installing needs no internet.

1. The machine needs UEFI or BIOS (amd64), two network ports, 2 GB of memory and
   an 8 GB disk.
2. The first port faces the internet and uses DHCP. The second serves
   192.168.1.0/24. With one port, that port is the inside.
3. After the restart the screen shows the address of the web interface and a
   setup code for the first sign-in.

Sign in on the console as root and type `ngfw` for the command line:

```
fw> configure
fw# set zone guest interface eth2
fw# set policy guest-web from guest to outside service web action allow
fw# show | compare
fw# commit confirmed 5
fw# confirm
```

## How it works

| Part | Where |
| --- | --- |
| API specification, the source of the server, client and command line syntax | `api/openapi.yaml` |
| Control service: draft, checks, commit, rollback | `cmd/ngfwd`, `internal/engine` |
| nftables rules and service configuration | `internal/render`, `internal/system` |
| Modules and containers | `internal/platform`, `cmd/ngfw-cni`, `packaging/modules` |
| Signatures of intrusion prevention | `internal/ips` |
| Log of decisions and alerts | `internal/traffic` |
| Command line | `cmd/ngfw`, `internal/cli` |
| Web interface | `web` |
| Debian package and ISO | `packaging`, `iso` |

A change goes into a draft. Committing checks it, applies it as a whole and
keeps it as a numbered version. A commit can go back by itself unless it is
confirmed in time.

The configuration of a firewall is a text file, `/etc/ngfw/ngfw.conf`, in the
form that `show configuration` prints. Copy it off to keep it safe. To use a
copied or edited file, put it there and run `systemctl restart ngfwd`, or type
`load <file>` in configuration mode to look at the difference first. A file with
a mistake is set aside and the last good configuration stays in force. Passwords
in it are encrypted with `/var/lib/ngfw/secret.key`, which stays on the firewall.

## Intrusion prevention, modules and containers

Each policy that allows traffic can also look for attacks in it. `detect` raises
an alert, `block` also stops the connection:

```
fw# set ips enabled
fw# set policy guest-web ips block
fw# commit
fw> show ips
fw> show log follow
```

`set ips on-failure deny` stops the traffic of blocking policies while the engine
starts or is down. Without it, that traffic passes without inspection.

The engine, Suricata 8, is a module. Modules run in containers on K3s, a small
Kubernetes, and only while the configuration needs them. Kubernetes writes no
firewall rules, routes or addresses. The firewall starts and forwards without it.

Your own programs can run there too. Each is a device with its own address on a
bridge, and the zone of the bridge decides what it may do:

```
fw# set interface apps type bridge mode static address 192.168.50.1/24
fw# set zone apps interface apps
fw# set container web image docker.io/library/nginx:1.29 interface apps address 192.168.50.10
```

Each module is a Debian package with its image inside, so it can be updated or
taken back on its own. The packages come from `packaging/build-modules.sh`.

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before adding a feature.

Needs Go, Node.js 22 and, for the traffic tests, root on Linux with nftables,
dnsmasq, iperf3, conntrack, dhclient, dig, pppd and pppoe-server.

```
make web test       # build the web interface, run the unit tests
sudo make e2e       # check real traffic between network namespaces
make deb ARCH=arm64 # build the package
```

`iso/build.sh` runs in Debian 13 on the target architecture. See
[the workflow](.github/workflows/build.yml).

## License

[Apache 2.0](LICENSE)
