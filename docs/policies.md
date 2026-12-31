# Zones, objects and policies

One list of policies decides about all traffic. A policy says from where to where, for whom, which
apps, whether attacks are looked for, and whether encrypted connections are opened. One line in the
log explains each decision.

## Zones

A zone is a group of interfaces with the same trust, such as `inside`, `outside` or `guest`. Policies
name zones and not ports, so they stay right when you move a network.

=== "Web interface"

    1. **Network › Interfaces**: edit the port and give it an address.
    2. **Network › Zones**: **Add zone** with this interface.

    ![A zone for guests](images/gui/policies/zones+guest.png)

=== "Command line"

    ```
    fw# set interface eth2 mode static address 192.168.20.1/24
    fw# set zone guest interface eth2 access dns access ping
    ```

`access` says which services of the firewall itself the zone may use: `https` (web interface and
API), `ssh`, `ping`, `dns`, `ntp` and `central`. The outside has none at first. An interface without a
zone passes no traffic.

For finer rules about the firewall itself, use a policy to the zone `firewall`. Such policies come
before `access`:

=== "Web interface"

    1. **Firewall › Address objects**: **Add address object** with the addresses of the administrators.
    2. **Firewall › Policies**: **Add policy** with **This firewall itself** as **To zone** that allows them, and below it one that
       rejects the others.

    ![Only administrators may open the web interface](images/gui/policies/policies+manage.png)

=== "Command line"

    ```
    fw# set address admins value 192.168.1.20
    fw# set policy manage from inside to firewall source admins service https action allow
    fw# set policy no-manage from inside to firewall service https action reject
    ```

## Address objects

Objects give names to addresses. Policies, NAT, routes, limits and threat blocking all use the same
ones.

| Type | Holds |
| --- | --- |
| `static` | Hosts, networks and ranges, such as `10.0.0.5`, `10.0.0.0/22`, `10.0.0.5-10.0.0.9` |
| `group` | Other objects |
| `dns` | The addresses of host names, looked up again and again |
| `feed` | A list that is downloaded, ready-made or from your own address |
| `dynamic` | What a program, a policy or a monitor puts in, without a commit |
| `interface` | The networks of an interface, also when the provider changes the prefix |
| `zone` | The networks on the interfaces of a zone and those behind them, without the default route |
| `device`, `user` | The addresses that devices, users and groups have now, and the hardware address where the sender is asked for. A device object can also hold [all devices of a kind](devices.md#all-devices-of-a-kind-in-a-policy), such as Android phones |
| `country` | The networks used in some countries, such as `set address benelux type country country BE country NL country LU` |
| `tag` | The networks of all routes with a [tag](tags.md) |

An object without contents matches nobody.

=== "Web interface"

    **Firewall › Address objects**: **Add** next to a type. The list tells static objects from dynamic ones,
    which fill themselves, and shows what each object holds now.

    ![An object with hosts and a range](images/gui/policies/addresses+servers.png)

    ![The list of address objects](images/gui/policies/addresses.png)

=== "Command line"

    ```
    fw# set address servers value 192.168.1.10 value "192.168.1.20 - 192.168.1.30"
    fw# set address updates type dns value deb.debian.org
    fw# set address quarantine type dynamic
    fw# commit
    fw# exit
    fw> object quarantine add 192.168.1.77
    fw> show objects
    ```

The API and the [Kubernetes operator](kubernetes.md) fill dynamic objects too. A policy can also do
it: `add-source-to` puts the sender of matching traffic into an object, for example to keep somebody
out who tries a forbidden port.

Lists of countries come from DB-IP every month, see [IP Geolocation by DB-IP](https://db-ip.com)
(CC BY 4.0). A VPN or a mobile network can hide where somebody is.

### Objects in place of typed addresses

Static objects, groups of them and names from the [address plan](address-plan.md) also stand for typed
addresses: gateways, DNS and DHCP servers, the target of a port forward, networks behind a VPN, SD-WAN
sites, BGP networks, RADIUS clients, SSH servers and log servers.

=== "Web interface"

    The fields for such addresses offer the objects while you type.

    ![A port forward to an object](images/gui/policies/nat+web.png)

=== "Command line"

    ```
    fw# set address nas value 192.168.1.10
    fw# set address core-router value 192.168.1.2
    fw# set destination-nat web from outside protocol tcp port 443 target nas
    fw# set route 10.20.0.0/16 gateway core-router
    ```

Where one address is needed, the object must have exactly one. A host name that is also the name of
an object with several addresses stays a host name.

### Renaming, and where something is used

`rename address nas to store` gives an entry another name, also everywhere it is used, and
`references address nas` lists those places. Both work for zones, services, interfaces, users, tags and
all other named entries, and the web interface does the same. What a dynamic object holds at the
moment does not move to its new name.

## Services

The firewall knows more than 200 services by name, from websites and mail to VPNs, calls, databases,
cameras, building controls and games. Use them wherever a service can be chosen: policies, NAT,
policy routes, tagging and SD-WAN.

=== "Web interface"

    Every menu for services has them, with a search by name, use or port. **Firewall › Services** lists them
    below your own. **Add service** makes one of your own, and
    the protocol **group** joins several.

    ![A service of your own](images/gui/policies/services+erp.png)

=== "Command line"

    ```
    fw# set policy remote-help from inside to outside service rdp service teamviewer action allow
    fw# set service erp protocol tcp port 8100 port 9200-9210
    fw# set service office protocol group member erp member rdp
    fw# commit
    fw> show services mail
    fw> show services 3389
    ```

- A service with several protocols has parts, such as `dns` with `dns-tcp` and `dns-udp`. A port forward
  takes the part of its own protocol by itself.
- A service of your own takes the place of a known one with the same name, also in groups.
- Known services are not in the configuration file. New ones come with updates of the firewall. A firewall
  that a central server manages must know a service too, so update it before you share policies with new names.
- Ports can only say so much: `teams` or `zoom` cover sound and video, and the rest of these goes over `https`.
  To allow or stop a program on any port, name an [app](apps.md).
- `ftp` is only the control connection. Files travel over ports that the server chooses, so add those of
  your server.

## Policies

=== "Web interface"

    **Firewall › Policies**: **Add policy**. The list shows the policies of each pair of zones together,
    because only those compete. Drag a policy by the dots in front of it to change the order, or press
    the arrow keys there. A menu that lacks what you need has **New…** at its end.

    ![A policy for guests](images/gui/policies/policies+guest-web.png)

    ![The list of policies](images/gui/policies/policies.png)

=== "Command line"

    ```
    fw# set policy guest-web from guest to outside service web action allow log
    fw# set policy no-servers from guest to inside destination servers action reject
    fw# move policy no-servers before guest-web
    ```

- They are checked from top to bottom, and the first match decides. **What matches none is denied.**
- `deny` drops silently, `reject` tells the sender. Answers to allowed connections always pass.
- An empty field means any. Several entries in one field mean one of them.
- `log` writes an entry for each new connection.
- A commit decides about new connections. Those already allowed go on until they close, or until
  `clear connections`.
- `show policies` counts the matches, and `disabled` skips a policy without deleting it.

What else a policy can do:

| Field | See |
| --- | --- |
| `user` | [Users and sign-in](users.md) |
| `app` | [Apps](apps.md) |
| `ips` | [Intrusion prevention](intrusion-prevention.md) |
| `tls` | [SSL inspection](decryption.md) |
| `ai` | Requests to AI services go through the [AI gateway](ai-gateway.md#programs-that-you-dont-set-up) |
| `company-accounts` | Only [accounts of your company](company-accounts.md) get in |
| `tag`, `set-tag` | [Traffic and route tags](tags.md) |

To see what would happen to a connection, ask. Nothing is sent:

=== "Web interface"

    **Diagnosis › Troubleshoot**, part **Which policy decides?** It can also try the draft before you commit.

    ![Which policy decides](images/gui/policies/troubleshoot~which-policy-decides.png)

=== "Command line"

    ```
    fw> test policy from 192.168.1.10 to 203.0.113.80 protocol tcp port 443
    ```

## NAT

A new firewall shares its internet address among all devices with one source NAT rule to the zone
`outside`. Another line in the same zone needs no further rule.

- **`source-nat`** replaces the sender. Without `address` it uses the one of the outgoing interface.
- **`destination-nat`** forwards a port. The target port can differ with `target-port`. It needs a
  policy for the inside address as well, see [Port forwards](home-network.md#port-forwards).
- Both take `source` objects and `tag`. A source NAT rule also matches `destination` and `service`, and
  with `keep` it leaves the sender unchanged, such as towards a VPN. The port of a port forward can be a
  service object.
- IPv6 needs no NAT. For lines without a prefix, see [IPv6](ipv6.md).

Both are in the web interface under **Firewall › NAT**:

![Port forwards and source NAT](images/gui/policies/nat.png)

## Fast path

Once the policies have allowed a connection, its packets skip most of Linux and go through the flow
table of the kernel. Traffic that is still being inspected, shaped or limited does not. `show
connections` lists what is open.
