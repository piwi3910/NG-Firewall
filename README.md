# NG Firewall

[![Build](https://github.com/piwi3910/NG-Firewall/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/piwi3910/NG-Firewall/actions/workflows/build.yml?query=branch%3Amain)
[![Docs](https://github.com/piwi3910/NG-Firewall/actions/workflows/docs.yml/badge.svg?branch=main)](https://piwi3910.github.io/NG-Firewall/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

A next generation firewall on standard Debian 13, for amd64 and arm64. A React web interface and a
command line in the style of Cisco and Juniper both use one API, described in
[api/openapi.yaml](api/openapi.yaml).

**[Documentation](https://piwi3910.github.io/NG-Firewall/)** ·
[Install](docs/install.md) ·
[Set up a home network](docs/home-network.md) ·
[Builds](https://github.com/piwi3910/NG-Firewall/actions/workflows/build.yml?query=branch%3Amain)

![The policies of a firewall in the web interface](docs/images/policies.png)

> **Status: early version.** Every feature is tested with real traffic on virtual machines, and each
> build installs its ISO on one. It has not been used on real hardware yet. Do not rely on it alone to
> protect a network.

## Features

| | |
| --- | --- |
| **Firewall** | One [policy](docs/policies.md) for zone, address, user, device, [app](docs/apps.md), [intrusion prevention](docs/intrusion-prevention.md) and [decryption](docs/decryption.md). Shared address objects, an [address plan](docs/address-plan.md) for one or many firewalls, NAT, [tags](docs/tags.md) on traffic and routes, [threat blocking](docs/threat-blocking.md), [DNS filtering](docs/dns-filtering.md) |
| **Internet** | [PPPoE, DHCP, VLANs, bridges, bonds](docs/home-network.md), [4G and 5G](docs/mobile-power.md), [IPv6, NAT64, DS-Lite, MAP and 6rd](docs/ipv6.md), traffic shaping, dynamic DNS, IPTV |
| **Routing** | [BGP, OSPF, IS-IS, RIP, BFD, EVPN, VRFs, policy routes and tunnels](docs/routing.md), [SD-WAN](docs/sd-wan.md) with acceleration |
| **VPN** | [WireGuard with QR codes, IPsec, Tailscale, Cloudflare Tunnel](docs/vpn.md) |
| **Publishing** | [Reverse proxy, load balancer, ACME certificates](docs/published-services.md), [web application firewall](docs/web-firewall.md) |
| **Access** | [Users, roles, second factor, OpenID Connect, SAML, LDAP, RADIUS](docs/users.md), [guest Wi-Fi](docs/guest-wifi.md), [accounts for Wi-Fi](docs/wifi-accounts.md), [SSH bastion](docs/ssh-bastion.md) |
| **Operation** | [Draft, commit and automatic undo](docs/configuration.md), [updates](docs/updates.md) on A and B partitions, [mirrored drives](docs/drives.md), [clusters](docs/cluster.md), [central management](docs/central-management.md), [monitors and alerts](docs/monitoring.md), [telemetry](docs/telemetry.md), [assistant](docs/assistant.md) |
| **Extras** | [Containers and an app catalogue](docs/containers.md), [Kubernetes operator](docs/kubernetes.md) |

## Try it

1. Get the ISO from a [release](https://github.com/piwi3910/NG-Firewall/releases) or a
   [build](https://github.com/piwi3910/NG-Firewall/actions/workflows/build.yml?query=branch%3Amain), and
   write it to a USB stick or start a virtual machine with it. **It erases the disk you choose.**
2. The machine needs two network ports, 2 GB of memory and a 16 GB disk. The first port faces the
   internet, the second serves 192.168.1.0/24.
3. After the restart, the screen shows the address of the web interface and a setup code.

[Install](docs/install.md) has every step. Raspberry Pi, Orange Pi and Banana Pi use
[disk images](docs/boards.md).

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

[How it works](docs/how-it-works.md) shows where things are. Read [CONTRIBUTING.md](CONTRIBUTING.md)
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
