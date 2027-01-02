<img src="docs/images/logo.webp" alt="" width="140">

# Kuvryn Guard

[![Build](https://github.com/azrtydxb/Kuvryn-Guard/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/azrtydxb/Kuvryn-Guard/actions/workflows/build.yml?query=branch%3Amain)
[![Docs](https://github.com/azrtydxb/Kuvryn-Guard/actions/workflows/docs.yml/badge.svg?branch=main)](https://azrtydxb.github.io/Kuvryn-Guard/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

A next generation firewall built for enterprises, homelabs and homes alike: a pair of firewalls in a
data center, every branch office, or the line at home. It uses standard Debian 13, for amd64 and arm64. A React web interface and a
command line in the style of Cisco and Juniper both use one API, described in
[api/openapi.yaml](api/openapi.yaml).

**[Documentation](https://azrtydxb.github.io/Kuvryn-Guard/)** ·
[Install](https://azrtydxb.github.io/Kuvryn-Guard/install/) ·
[Where to start](https://azrtydxb.github.io/Kuvryn-Guard/#where-to-start) ·
[Builds](https://github.com/azrtydxb/Kuvryn-Guard/actions/workflows/build.yml?query=branch%3Amain)

![The policies of a firewall in the web interface](https://azrtydxb.github.io/Kuvryn-Guard/images/gui/index/_front.png)

> **Status: early version.** Every feature is tested with real traffic on virtual machines, and each
> build installs its ISO on one. On real hardware it is new, and few machines have been tried. Do not rely
> on it alone to protect a network.

## Features

| | |
| --- | --- |
| **Firewall** | A [map of your network](https://azrtydxb.github.io/Kuvryn-Guard/devices/) with every device recognised by itself and its live traffic. [Switches and access points](https://azrtydxb.github.io/Kuvryn-Guard/switches/) of UniFi, Omada, MikroTik, OpenWrt, SONiC, Meraki and others that get your VLANs and tell where devices are. One [list of policies](https://azrtydxb.github.io/Kuvryn-Guard/policies/) for zone, address, user, device, time, [app](https://azrtydxb.github.io/Kuvryn-Guard/apps/), [websites](https://azrtydxb.github.io/Kuvryn-Guard/web-filter/), [file types](https://azrtydxb.github.io/Kuvryn-Guard/file-types/), [domain lists](https://azrtydxb.github.io/Kuvryn-Guard/domain-lists/), [intrusion prevention](https://azrtydxb.github.io/Kuvryn-Guard/intrusion-prevention/), [malware scanning](https://azrtydxb.github.io/Kuvryn-Guard/malware-scanning/), [SSL inspection](https://azrtydxb.github.io/Kuvryn-Guard/decryption/) and [tenant restrictions per cloud service](https://azrtydxb.github.io/Kuvryn-Guard/company-accounts/). A [security check](https://azrtydxb.github.io/Kuvryn-Guard/security-check/) with a score, warnings about [weak encryption](https://azrtydxb.github.io/Kuvryn-Guard/encryption/), and advice on policies that nobody uses or that allow too much. Shared address objects, [IPAM](https://azrtydxb.github.io/Kuvryn-Guard/address-plan/) for one or many firewalls, [tags](https://azrtydxb.github.io/Kuvryn-Guard/tags/) on traffic and routes, [time ranges](docs/time-ranges.md) such as every third Friday or chosen dates, a [threat center](https://azrtydxb.github.io/Kuvryn-Guard/threat-center/) with a live feed of what every protection found, [threat blocking](https://azrtydxb.github.io/Kuvryn-Guard/threat-blocking/) with free and paid sources, [quarantine](https://azrtydxb.github.io/Kuvryn-Guard/quarantine/) for devices that attack, [decoys](https://azrtydxb.github.io/Kuvryn-Guard/decoy/) that catch who looks around, alerts about [unusual behaviour](https://azrtydxb.github.io/Kuvryn-Guard/unusual-behaviour/) of a device, [automatic blocks](https://azrtydxb.github.io/Kuvryn-Guard/automatic-blocks/) of senders that try to get in, [limits against floods and port scans](https://azrtydxb.github.io/Kuvryn-Guard/limits/), [DNS filtering](https://azrtydxb.github.io/Kuvryn-Guard/dns-filtering/), a [filtering proxy](https://azrtydxb.github.io/Kuvryn-Guard/proxy/) for HTTP, HTTPS, SOCKS and FTP |
| **Internet** | [PPPoE, DHCP, VLANs, bridges with RSTP, bonds](https://azrtydxb.github.io/Kuvryn-Guard/home-network/), [Wi-Fi cards as access point or client](docs/wifi.md), [4G and 5G](https://azrtydxb.github.io/Kuvryn-Guard/mobile-power/), [IPv6, NAT64, DS-Lite, MAP and 6rd](docs/ipv6.md), [traffic shaping, bandwidth limits and priority](docs/bandwidth.md), dynamic DNS, IPTV, [time server with NTS, PTP and GPS](https://azrtydxb.github.io/Kuvryn-Guard/time/) |
| **Routing** | [BGP, OSPF, IS-IS, RIP, BFD, EVPN, VRFs, another way out for chosen traffic, tunnels](https://azrtydxb.github.io/Kuvryn-Guard/routing/), [SD-WAN](https://azrtydxb.github.io/Kuvryn-Guard/sd-wan/) with acceleration |
| **VPN** | [WireGuard with QR codes, OpenVPN, IPsec, Tailscale, Headscale, ZeroTier, Cloudflare Tunnel, Pangolin, ngrok](https://azrtydxb.github.io/Kuvryn-Guard/vpn/) |
| **Publishing** | [Reverse proxy](https://azrtydxb.github.io/Kuvryn-Guard/published-services/), [load balancer](https://azrtydxb.github.io/Kuvryn-Guard/load-balancer/), [certificates](https://azrtydxb.github.io/Kuvryn-Guard/certificates/), [web application firewall](https://azrtydxb.github.io/Kuvryn-Guard/web-firewall/), [sign-in before servers](https://azrtydxb.github.io/Kuvryn-Guard/visitor-sign-in/) |
| **Access** | [Users, roles, second factor, OpenID Connect, SAML, LDAP, RADIUS](https://azrtydxb.github.io/Kuvryn-Guard/users/), [guest Wi-Fi](https://azrtydxb.github.io/Kuvryn-Guard/guest-wifi/), [accounts for Wi-Fi](https://azrtydxb.github.io/Kuvryn-Guard/wifi-accounts/), [SSL VPN portal](https://azrtydxb.github.io/Kuvryn-Guard/ssl-vpn/), [SSH bastion](https://azrtydxb.github.io/Kuvryn-Guard/ssh-bastion/) |
| **Operation** | [Dashboards](https://azrtydxb.github.io/Kuvryn-Guard/dashboards/) that you arrange yourself, [draft, commit and automatic undo](https://azrtydxb.github.io/Kuvryn-Guard/configuration/), [turning anything off without deleting it](https://azrtydxb.github.io/Kuvryn-Guard/turning-off/), by hand, by time or when something fails, [updates](https://azrtydxb.github.io/Kuvryn-Guard/updates/) on A and B partitions, [mirrored drives](https://azrtydxb.github.io/Kuvryn-Guard/drives/), [clusters](https://azrtydxb.github.io/Kuvryn-Guard/cluster/), [central management](https://azrtydxb.github.io/Kuvryn-Guard/central-management/), [reports](https://azrtydxb.github.io/Kuvryn-Guard/reports/), [monitors](https://azrtydxb.github.io/Kuvryn-Guard/monitoring/), [incidents](https://azrtydxb.github.io/Kuvryn-Guard/incidents/) with their probable cause, a [watchdog](https://azrtydxb.github.io/Kuvryn-Guard/watchdog/) with your own rules, [speed test and history of internet lines](https://azrtydxb.github.io/Kuvryn-Guard/internet-lines/), [notifications](https://azrtydxb.github.io/Kuvryn-Guard/notifications/) by mail, phone and chat, [backups elsewhere](https://azrtydxb.github.io/Kuvryn-Guard/configuration/#store-copies-somewhere-else-by-itself), [hardware health](https://azrtydxb.github.io/Kuvryn-Guard/hardware/), [telemetry](https://azrtydxb.github.io/Kuvryn-Guard/telemetry/), [log formats for SIEM products](https://azrtydxb.github.io/Kuvryn-Guard/siem/), [assistant](https://azrtydxb.github.io/Kuvryn-Guard/assistant/), [API](https://azrtydxb.github.io/Kuvryn-Guard/api/) with its documentation built in, [API keys and an MCP server](https://azrtydxb.github.io/Kuvryn-Guard/api-access/) for programs and AI agents |
| **Extras** | [AI gateway](https://azrtydxb.github.io/Kuvryn-Guard/ai-gateway/) with models, limits and budgets per person, also for programs that nobody set up, [containers and an app catalogue](https://azrtydxb.github.io/Kuvryn-Guard/containers/), [virtual machines](https://azrtydxb.github.io/Kuvryn-Guard/virtual-machines/), [USB and Bluetooth devices](https://azrtydxb.github.io/Kuvryn-Guard/host-devices/) for both, [disks on a NAS](https://azrtydxb.github.io/Kuvryn-Guard/storage/) over NFS, SMB, iSCSI, NVMe over TCP or from TrueNAS, [backups of both](https://azrtydxb.github.io/Kuvryn-Guard/vm-backup/) with Velero, [Kubernetes clusters](https://azrtydxb.github.io/Kuvryn-Guard/kubernetes/) whose services, Ingresses and certificates the load balancer and reverse proxy follow |

## Try it

1. Get the ISO from a [release](https://github.com/azrtydxb/Kuvryn-Guard/releases) or a
   [build](https://github.com/azrtydxb/Kuvryn-Guard/actions/workflows/build.yml?query=branch%3Amain), and
   write it to a USB stick or start a virtual machine with it. **It erases the disk you choose.**
2. The machine needs two network ports, 2 GB of memory and a 16 GB disk. The first port faces the
   internet, the second serves 192.168.1.0/24.
3. After the restart, the screen shows the address of the web interface and a setup code.

[Install](https://azrtydxb.github.io/Kuvryn-Guard/install/) has every step. Raspberry Pi, Orange Pi and Banana Pi use
[disk images](https://azrtydxb.github.io/Kuvryn-Guard/boards/).

```
$ ssh admin@192.168.1.1
fw> configure
fw# set zone guest interface eth2
fw# set policy guest-web from guest to outside service web action allow
fw# show | compare
fw# commit
fw# confirm
```

## Development

[How it works](https://azrtydxb.github.io/Kuvryn-Guard/how-it-works/) shows where things are. Read [CONTRIBUTING.md](CONTRIBUTING.md)
before adding a feature.

Needs Go, Node.js 26 and, for the traffic tests, root on Linux with the packages in
[test/e2e/Dockerfile](test/e2e/Dockerfile).

```
make web test       # build the web interface, run the unit tests
sudo make e2e       # check real traffic between network namespaces
make deb ARCH=arm64 # build the package
make docs           # build the website, after pip install -r docs/requirements.txt
```

`iso/build.sh` runs in Debian 13 on the target architecture. See
[the workflow](.github/workflows/build.yml).

## Security

Report a hole in security [in private](SECURITY.md), not as an issue.

## License

[Apache 2.0](LICENSE)
