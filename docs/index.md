# Kuvryn Guard

![](images/logo.png){ width="260" }

A next generation firewall on standard Debian 13, for amd64 and arm64. A web interface and a command
line in the style of Cisco and Juniper both use one API.

[Install it](install.md){ .md-button .md-button--primary }
[Set up a home network](home-network.md){ .md-button }

![The policies of a firewall in the web interface](images/policies.png)

!!! warning "Early version"
    Everything described here is built and tested on virtual machines with real traffic, on the kernel
    of Debian 13. It has not run on real hardware for longer yet. Do not rely on it alone to protect a
    network.

## What it does

<div class="grid cards" markdown>

- **One policy decides**

    Zone, user, device, app, intrusion prevention and SSL inspection in one rule, and one line in the log
    that explains it. [Policies](policies.md), [apps](apps.md),
    [intrusion prevention](intrusion-prevention.md), [malware scanning](malware-scanning.md), [SSL inspection](decryption.md)

- **Changes that cannot lock you out**

    Edit a draft, look at the difference, commit all of it at once. Unless you confirm, it goes back by
    itself. [Configuration](configuration.md)

- **Internet lines of all kinds**

    PPPoE, DHCP, fixed addresses, VLANs, 4G and 5G, IPv6 with changing prefixes, DS-Lite, MAP and NAT64.
    [Home network](home-network.md), [IPv6](ipv6.md), [Wi-Fi card](wifi.md), [mobile backup](mobile-power.md)

- **VPN and sites**

    WireGuard with a QR code, IPsec, Tailscale, Cloudflare Tunnel, and SD-WAN over several lines.
    [VPN](vpn.md), [SD-WAN](sd-wan.md)

- **Routing**

    BGP, OSPF, IS-IS, RIP, BFD, EVPN, VRFs, and another way out for chosen traffic. [Routing](routing.md)

- **Protection for the whole house**

    DNS filtering, threat lists, guest Wi-Fi, accounts for Wi-Fi and speed limits per device.
    [Web filter](web-filter.md), [DNS filtering](dns-filtering.md), [threat blocking](threat-blocking.md), [quarantine](quarantine.md), [decoys](decoy.md), [unusual behaviour](unusual-behaviour.md), [automatic blocks](automatic-blocks.md), [limits against floods and port scans](limits.md), [security check](security-check.md), [guests](guest-wifi.md)

- **AI services under control**

    One address for Claude, OpenAI, Gemini or your own server, with models and budgets per person. The keys
    stay on the firewall. [AI gateway](ai-gateway.md)

- **Publishing services**

    Reverse proxy, load balancer, automatic certificates and a web application firewall.
    [Published services](published-services.md), [certificates](certificates.md), [web firewall](web-firewall.md), [sign-in before servers](visitor-sign-in.md)

- **More than one firewall**

    Clusters of two with connections that survive a failure, and one place to manage them all.
    [Cluster](cluster.md), [central management](central-management.md)

- **Safe to update**

    A new version goes into a second system partition and goes back by itself if something stops working.
    [Updates](updates.md), [mirrored drives](drives.md), [hardening](hardening.md)

</div>

## Not there yet

- The Raspberry Pi 5, whose network port needs a newer kernel than Debian 13 has.

Each page names the limits of its feature.

## Help

[When something is wrong](troubleshooting.md) has the usual problems. For anything else, open an
[issue](https://github.com/piwi3910/NG-Firewall/issues). Kuvryn Guard is free software under the
[Apache License 2.0](https://github.com/piwi3910/NG-Firewall/blob/main/LICENSE).
