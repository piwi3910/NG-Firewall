# Kuvryn Guard

![](images/logo.webp){ width="140" }

A next generation firewall built for enterprises, homelabs and homes alike. The same system is meant for a pair of
firewalls in a data center, every branch office, and the line at home. It uses standard Debian 13, for amd64
and arm64. A web interface and a command line in the style of Cisco and Juniper both use one API.

[Install it](install.md){ .md-button .md-button--primary }
[Where to start](#where-to-start){ .md-button }

<!-- pictures: set zone guest interface eth2 access dns access ping; set address nas value 192.168.1.10; set address servers value 192.168.1.10 value 192.168.1.20-192.168.1.30; set policy web from outside service https action allow send-to address nas; set policy guest-web from guest to outside service web action allow log; set policy no-servers from guest to inside destination servers action reject -->

![The policies of a firewall in the web interface](images/gui/index/_front.png)

!!! warning "Early version"
    Everything described here is built and tested on virtual machines with real traffic, on the kernel
    of Debian 13. On real hardware it is new, and few machines have been tried. Do not rely on it alone to
    protect a network.

## Where to start

[Install it](install.md), then [set up internet and networks](home-network.md). What comes next depends on
where it stands. Every feature is there in all three.

<div class="grid cards" markdown>

- **Enterprise**

    1. Two firewalls that [take over from each other](cluster.md), with [mirrored drives](drives.md).
    2. Administrators and staff from [Entra ID, Google, LDAP or RADIUS](users.md), with roles and a second factor.
    3. [Policies](policies.md) per user and app, [SSL inspection](decryption.md) and
       [intrusion prevention](intrusion-prevention.md).
    4. Branches over [SD-WAN](sd-wan.md) or [IPsec](vpn.md), with [BGP and OSPF](routing.md), and
       [one place to manage them all](central-management.md).
    5. Logs to your [SIEM](siem.md), and [802.1X accounts](wifi-accounts.md) for each person.

- **Homelab**

    1. VLANs with their own [zones](policies.md), and [your switches and access points](switches.md) set up from here.
    2. [Containers](containers.md), [virtual machines](virtual-machines.md) and [your Kubernetes cluster](kubernetes.md).
    3. A [reverse proxy](published-services.md) with [certificates](certificates.md) and a
       [sign-in](visitor-sign-in.md) in front.
    4. [BGP](routing.md) to your cluster, and [measurements](telemetry.md) for Prometheus.

- **Home**

    1. The [line of your provider](home-network.md#internet-with-pppoe), and
       [the switch from your old router](home-network.md#replace-the-router-you-have).
    2. [DNS filtering](dns-filtering.md) and [threat blocking](threat-blocking.md) for every device.
    3. [Captive portal](guest-wifi.md), and [hours for children](policies.md#policies-with-hours).
    4. [Phones on the way](vpn.md) with a QR code.

</div>

## What it does

<div class="grid cards" markdown>

- **One policy decides**

    Zone, user, device, app, intrusion prevention and SSL inspection in one rule, and one line in the log
    that explains it. [Policies](policies.md), [apps](apps.md),
    [intrusion prevention](intrusion-prevention.md), [malware scanning](malware-scanning.md), [SSL inspection](decryption.md)

- **Changes that cannot lock you out**

    Edit a draft, look at the difference, commit all of it at once. Unless you confirm, it goes back by
    itself. [Configuration](configuration.md), [turning things off](turning-off.md)

- **Internet lines of all kinds**

    PPPoE, DHCP, fixed addresses, VLANs, 4G and 5G, IPv6 with changing prefixes, DS-Lite, MAP and NAT64.
    [Internet and networks](home-network.md), [IPv6](ipv6.md), [Wi-Fi card](wifi.md), [mobile backup](mobile-power.md)

- **VPN and sites**

    WireGuard with a QR code, OpenVPN, IPsec, Tailscale, Headscale, ZeroTier, Cloudflare Tunnel, Pangolin, ngrok, and SD-WAN over several lines.
    [VPN](vpn.md), [SD-WAN](sd-wan.md)

- **Routing**

    BGP, OSPF, IS-IS, RIP, BFD, EVPN, VRFs, and another way out for chosen traffic. [Routing](routing.md)

- **Protection for the whole network**

    DNS filtering, threat lists, guest Wi-Fi, accounts for Wi-Fi and speed limits per device.
    [Web filter](web-filter.md), [file types](file-types.md), [domain lists](domain-lists.md), [DNS filtering](dns-filtering.md), [threat center](threat-center.md), [threat blocking](threat-blocking.md), [quarantine](quarantine.md), [decoys](decoy.md), [unusual behaviour](unusual-behaviour.md), [automatic blocks](automatic-blocks.md), [limits against floods and port scans](limits.md), [security check](security-check.md), [guests](guest-wifi.md), [proxy](proxy.md)

- **See what happens**

    Dashboards that you arrange, a map of every device with its traffic, reports, and a log with filters. Messages
    to your phone, and a watchdog that repairs.
    [Dashboards](dashboards.md), [devices](devices.md), [reports](reports.md), [monitoring](monitoring.md),
    [notifications](notifications.md), [incidents](incidents.md), [watchdog](watchdog.md), [hardware](hardware.md), [assistant](assistant.md)

- **Apps and virtual machines**

    Home Assistant, UniFi and others from a catalogue, containers of your own, and whole systems such as Debian, kept
    apart from the firewall itself. [Containers](containers.md), [virtual machines](virtual-machines.md), [Kubernetes](kubernetes.md)

- **AI services under control**

    One address for Claude, OpenAI, Gemini or your own server, with models and budgets per person. The keys
    stay on the firewall. [AI gateway](ai-gateway.md)

- **Publishing services**

    Reverse proxy, load balancer, automatic certificates and a web application firewall.
    [Published services](published-services.md), [load balancer](load-balancer.md), [certificates](certificates.md), [web firewall](web-firewall.md), [sign-in before servers](visitor-sign-in.md)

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
[issue](https://github.com/azrtydxb/Kuvryn-Guard/issues). Kuvryn Guard is free software under the
[Apache License 2.0](https://github.com/azrtydxb/Kuvryn-Guard/blob/main/LICENSE).
