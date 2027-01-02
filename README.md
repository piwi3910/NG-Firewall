<img src="docs/images/logo.webp" alt="" width="300">

# Kuvryn Guard

[![Build](https://github.com/piwi3910/NG-Firewall/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/piwi3910/NG-Firewall/actions/workflows/build.yml?query=branch%3Amain)
[![Docs](https://github.com/piwi3910/NG-Firewall/actions/workflows/docs.yml/badge.svg?branch=main)](https://piwi3910.github.io/NG-Firewall/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

A next generation firewall built for enterprises, homelabs and homes alike: a pair of firewalls in a
data center, every branch office, or the line at home. It uses standard Debian 13, for amd64 and arm64. A React web interface and a
command line in the style of Cisco and Juniper both use one API, described in
[api/openapi.yaml](api/openapi.yaml).

**[Documentation](https://piwi3910.github.io/NG-Firewall/)** ·
[Install](https://piwi3910.github.io/NG-Firewall/install/) ·
[Where to start](https://piwi3910.github.io/NG-Firewall/#where-to-start) ·
[Builds](https://github.com/piwi3910/NG-Firewall/actions/workflows/build.yml?query=branch%3Amain)

![The policies of a firewall in the web interface](https://piwi3910.github.io/NG-Firewall/images/gui/index/_front.png)

> **Status: early version.** Every feature is tested with real traffic on virtual machines, and each
> build installs its ISO on one. On real hardware it is new, and few machines have been tried. Do not rely
> on it alone to protect a network.

## Features

| | |
| --- | --- |
| **Firewall** | A [map of your network](https://piwi3910.github.io/NG-Firewall/devices/) with every device recognised by itself and its live traffic. [Switches and access points](https://piwi3910.github.io/NG-Firewall/switches/) of UniFi, Omada, MikroTik, OpenWrt, SONiC, Meraki and others that get your VLANs and tell where devices are. One [list of policies](https://piwi3910.github.io/NG-Firewall/policies/) for zone, address, user, device, time, [app](https://piwi3910.github.io/NG-Firewall/apps/), [websites](https://piwi3910.github.io/NG-Firewall/web-filter/), [intrusion prevention](https://piwi3910.github.io/NG-Firewall/intrusion-prevention/), [malware scanning](https://piwi3910.github.io/NG-Firewall/malware-scanning/), [SSL inspection](https://piwi3910.github.io/NG-Firewall/decryption/) and [company accounts only](https://piwi3910.github.io/NG-Firewall/company-accounts/). A [security check](https://piwi3910.github.io/NG-Firewall/security-check/) with a score, and advice on policies that nobody uses or that allow too much. Shared address objects, [IPAM](https://piwi3910.github.io/NG-Firewall/address-plan/) for one or many firewalls, [tags](https://piwi3910.github.io/NG-Firewall/tags/) on traffic and routes, [time ranges](docs/time-ranges.md) such as every third Friday or chosen dates, [threat blocking](https://piwi3910.github.io/NG-Firewall/threat-blocking/), [quarantine](https://piwi3910.github.io/NG-Firewall/quarantine/) for devices that attack, [decoys](https://piwi3910.github.io/NG-Firewall/decoy/) that catch who looks around, alerts about [unusual behaviour](https://piwi3910.github.io/NG-Firewall/unusual-behaviour/) of a device, [automatic blocks](https://piwi3910.github.io/NG-Firewall/automatic-blocks/) of senders that try to get in, [limits against floods and port scans](https://piwi3910.github.io/NG-Firewall/limits/), [DNS filtering](https://piwi3910.github.io/NG-Firewall/dns-filtering/), a [filtering proxy](https://piwi3910.github.io/NG-Firewall/proxy/) for HTTP, HTTPS, SOCKS and FTP |
| **Internet** | [PPPoE, DHCP, VLANs, bridges, bonds](https://piwi3910.github.io/NG-Firewall/home-network/), [Wi-Fi cards as access point or client](docs/wifi.md), [4G and 5G](https://piwi3910.github.io/NG-Firewall/mobile-power/), [IPv6, NAT64, DS-Lite, MAP and 6rd](docs/ipv6.md), [traffic shaping, bandwidth limits and priority](docs/bandwidth.md), dynamic DNS, IPTV, [time server with NTS, PTP and GPS](https://piwi3910.github.io/NG-Firewall/time/) |
| **Routing** | [BGP, OSPF, IS-IS, RIP, BFD, EVPN, VRFs, another way out for chosen traffic, tunnels](https://piwi3910.github.io/NG-Firewall/routing/), [SD-WAN](https://piwi3910.github.io/NG-Firewall/sd-wan/) with acceleration |
| **VPN** | [WireGuard with QR codes, OpenVPN, IPsec, Tailscale, Cloudflare Tunnel](https://piwi3910.github.io/NG-Firewall/vpn/) |
| **Publishing** | [Reverse proxy, load balancer](https://piwi3910.github.io/NG-Firewall/published-services/), [certificates](https://piwi3910.github.io/NG-Firewall/certificates/), [web application firewall](https://piwi3910.github.io/NG-Firewall/web-firewall/), [sign-in before servers](https://piwi3910.github.io/NG-Firewall/visitor-sign-in/) |
| **Access** | [Users, roles, second factor, OpenID Connect, SAML, LDAP, RADIUS](https://piwi3910.github.io/NG-Firewall/users/), [guest Wi-Fi](https://piwi3910.github.io/NG-Firewall/guest-wifi/), [accounts for Wi-Fi](https://piwi3910.github.io/NG-Firewall/wifi-accounts/), [SSL VPN portal](https://piwi3910.github.io/NG-Firewall/ssl-vpn/), [SSH bastion](https://piwi3910.github.io/NG-Firewall/ssh-bastion/) |
| **Operation** | [Dashboards](https://piwi3910.github.io/NG-Firewall/dashboards/) that you arrange yourself, [draft, commit and automatic undo](https://piwi3910.github.io/NG-Firewall/configuration/), [turning anything off without deleting it](https://piwi3910.github.io/NG-Firewall/turning-off/), by hand, by time or when something fails, [updates](https://piwi3910.github.io/NG-Firewall/updates/) on A and B partitions, [mirrored drives](https://piwi3910.github.io/NG-Firewall/drives/), [clusters](https://piwi3910.github.io/NG-Firewall/cluster/), [central management](https://piwi3910.github.io/NG-Firewall/central-management/), [reports](https://piwi3910.github.io/NG-Firewall/reports/), [monitors](https://piwi3910.github.io/NG-Firewall/monitoring/), a [watchdog](https://piwi3910.github.io/NG-Firewall/watchdog/) with your own rules, [speed test and history of internet lines](https://piwi3910.github.io/NG-Firewall/internet-lines/), [notifications](https://piwi3910.github.io/NG-Firewall/notifications/) by mail, phone and chat, [backups elsewhere](https://piwi3910.github.io/NG-Firewall/configuration/#store-copies-somewhere-else-by-itself), [hardware health](https://piwi3910.github.io/NG-Firewall/hardware/), [telemetry](https://piwi3910.github.io/NG-Firewall/telemetry/), [log formats for SIEM products](https://piwi3910.github.io/NG-Firewall/siem/), [assistant](https://piwi3910.github.io/NG-Firewall/assistant/) |
| **Extras** | [AI gateway](https://piwi3910.github.io/NG-Firewall/ai-gateway/) with models, limits and budgets per person, also for programs that nobody set up, [containers and an app catalogue](https://piwi3910.github.io/NG-Firewall/containers/), [virtual machines](https://piwi3910.github.io/NG-Firewall/virtual-machines/), [backups of both](https://piwi3910.github.io/NG-Firewall/vm-backup/) with Velero, [Kubernetes operator](https://piwi3910.github.io/NG-Firewall/kubernetes/) |

## Try it

1. Get the ISO from a [release](https://github.com/piwi3910/NG-Firewall/releases) or a
   [build](https://github.com/piwi3910/NG-Firewall/actions/workflows/build.yml?query=branch%3Amain), and
   write it to a USB stick or start a virtual machine with it. **It erases the disk you choose.**
2. The machine needs two network ports, 2 GB of memory and a 16 GB disk. The first port faces the
   internet, the second serves 192.168.1.0/24.
3. After the restart, the screen shows the address of the web interface and a setup code.

[Install](https://piwi3910.github.io/NG-Firewall/install/) has every step. Raspberry Pi, Orange Pi and Banana Pi use
[disk images](https://piwi3910.github.io/NG-Firewall/boards/).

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

[How it works](https://piwi3910.github.io/NG-Firewall/how-it-works/) shows where things are. Read [CONTRIBUTING.md](CONTRIBUTING.md)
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
