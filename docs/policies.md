# Zones, objects and policies

One list of policies decides about all traffic. A policy says from where to where, for whom and which
apps, and also what happens to the traffic: which servers get it, which way it leaves, which sender the
other side sees and whether attacks are looked for. One line in the log explains each decision.

## Zones

A zone is a group of interfaces with the same trust, such as `inside`, `outside` or `guest`. Policies
name zones and not ports, so they stay right when you move a network.

=== "Web interface"

    1. **Network › Interfaces**: edit the port and give it an address.
    2. **Policies and objects › Zones**: **Add zone** with this interface.

    ![A zone for guests](images/gui/policies/zones+guest.png)

=== "Command line"

    ```
    fw# set interface eth2 mode static address 192.168.20.1/24
    fw# set zone guest interface eth2 access dns access ping
    ```

`access` says which services of the firewall itself the zone may use: `https` (web interface and
API, on [port 4443](install.md#port-of-the-web-interface-and-api)), `ssh`, `ping`, `dns`, `ntp` and `central`. The outside has none at first. An interface without a
zone passes no traffic.

For finer rules about the firewall itself, use a policy to the zone `firewall`. Such policies come
before `access`:

=== "Web interface"

    1. **Policies and objects › Address objects**: **Add address object** with the addresses of the administrators.
    2. **Policies and objects › Policies**: **Add policy** with **Firewall (local)** as **To zone** that allows them, and below it one that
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

    **Policies and objects › Address objects**: **Add** next to a type. The list tells static objects from dynamic ones,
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

### Objects from IPAM

Every subnet, address and range in [IPAM](address-plan.md) is an address object under its own name. Policies, NAT, routes, groups and
all other settings that take an object take these too, and a change in IPAM takes effect everywhere.

=== "Web interface"

    **Policies and objects › Address objects** has them in the group **IPAM**, where you can add and edit them as well. Menus for address objects
    show them with their addresses under **IPAM**, and end with **New IPAM address** and **New IPAM subnet**.

    ![A policy with names from IPAM](images/gui/policies/policies+backup-nas.png)

=== "Command line"

    ```
    fw# set subnet office prefix 192.168.30.0/24
    fw# set allocation backup-server subnet office address 192.168.30.10
    fw# set policy backup-nas from inside to guest source office destination backup-server action allow
    fw# commit
    fw# exit
    fw> show objects office
    ```

Static objects with one address or prefix can [move to IPAM](address-plan.md#from-address-objects) and keep their name.

### Ready-made objects

Every firewall has objects for well-known networks. Use them wherever an address object can be chosen, without adding
anything first.

| Object | What it holds |
| --- | --- |
| `private-networks` | All private networks. Also apart: `private-ipv4`, with its parts `private-10`, `private-172` and `private-192`, and `private-ipv6` |
| `public-networks` | The internet: every address that is not private or for a special purpose |
| `bogons` | Senders that cannot come from the internet: private networks and all special ones below |
| `carrier-nat`, `link-local`, `loopback`, `multicast`, `broadcast`, `documentation`, `benchmarking`, `reserved` | Networks for one purpose. `link-local` and `multicast` also apart for `-ipv4` and `-ipv6` |
| `multicast-mdns`, `multicast-ssdp` | Where devices look for each other, such as televisions and printers |
| `public-dns` | Well-known DNS servers: `google-dns`, `cloudflare-dns`, `quad9-dns`, `opendns` and `adguard-dns` |
| `all-ipv4`, `all-ipv6`, `nat64`, `ipv6-tunnels`, `cloud-metadata` | Every address of one kind, IPv6 transition, and where cloud servers read their keys |

=== "Web interface"

    Menus for address objects show them under **Ready-made**. **Policies and objects › Address objects** has them
    in the first group, **Ready-made**, with what each one holds.

    ![A policy that keeps guests out of private networks](images/gui/policies/policies+guests-stay-out.png)

=== "Command line"

    ```
    fw# set policy guests-stay-out from guest to inside destination private-networks action deny
    fw# commit
    fw# exit
    fw> show objects private-networks
    ```

- An object, subnet or planned address of your own takes the place of a ready-made one with the same name, also in groups.
- They are not in the configuration file. New ones come with updates of the firewall. Update the firewalls that a
  central server manages before you share policies that name them.
- Some providers give out addresses from `carrier-nat` or a private network. Behind such a line, or behind another
  router, a policy that denies `bogons` from the internet also stops the provider's own equipment.
- `public-dns` only holds the servers named here. To stop devices from using any other DNS server, deny the services
  `dns` and `dns-over-tls` to the internet.

### Objects in place of typed addresses

Static objects, groups of them and names from [IPAM](address-plan.md) also stand for typed
addresses: gateways, DNS and DHCP servers, the target of a port forward, networks behind a VPN, SD-WAN
sites, BGP networks, RADIUS clients, SSH servers and log servers.

=== "Web interface"

    The fields for such addresses offer the objects while you type.

    ![A port for a server, given as an object](images/gui/policies/policies+web.png)

=== "Command line"

    ```
    fw# set address nas value 192.168.1.10
    fw# set address core-router value 192.168.1.2
    fw# set policy web from outside service https action allow send-to address nas
    fw# set route 10.20.0.0/16 gateway core-router
    ```

Where one address is needed, the object must have exactly one. A host name that is also the name of
an object with several addresses stays a host name.

### Names

On the command line, you give each entry its name. The web interface suggests one wherever you add something with
a name, from what you choose: a policy from `kids` to `internet` that denies `https` becomes
`block-kids-to-internet-https`, and an object with the address 192.168.1.10 becomes `host-192-168-1-10`, or `nas`
if the firewall knows that address under this name.

Entries inside another one get a name too, such as the servers of a load balancer, the routes of a reverse proxy, SSH
keys and DHCP reservations. So do API keys, imported projects and the members of a cluster. While you have not chosen
anything that says more, the name is a number, such as `zone1`.

The suggestion changes along with your choices. Type over it to use a name of your own, which then stays. Empty
the field to get the suggestion back. A name that exists already gets a number at its end. What is saved keeps its
name, also when you change its settings later.

There is no suggestion where something else decides the name, such as for a network port, a domain, an HTTP header or
an environment variable.

![A new policy with the name that the firewall suggests](images/gui/policies/_suggested-name.png)

### Renaming, and where something is used

Give a zone, an interface, an object, a user or anything else another name, and everything that uses it
follows by itself: in the web interface by typing the new name in its dialog, and on the command line with
`rename address nas to store`. **Review and commit** shows it as one change, `nas → store`. Behind each name is
a [fixed number](configuration.md#names-and-uuids) that never changes, so nothing is lost on the way. What a
dynamic object holds at the moment moves too.

The name of a network port is the one that Linux gives it, such as `enp3s0`, so the settings of a port only
work under that name. Use the description for a name of your own.

`references address nas` lists where something is used.

In the web interface, the dialog of an object, zone, interface and so on ends with **Used in**. Click a
place there to change or delete what uses it. Afterwards you are back where you started, and what you
typed there is still there. The same list appears when you delete something that is still in use. Under **Use instead**, choose what takes
its place everywhere. On the command line, `replace zone inside with lan` deletes the zone `inside` and puts
`lan` wherever it was used.

## Services

The firewall knows more than 200 services by name, from websites and mail to VPNs, calls, databases,
cameras, building controls and games. Use them wherever a service can be chosen, such as in policies and
tagging rules.

=== "Web interface"

    Every menu for services has them, with a search by name, use or port. **Policies and objects › Services** lists them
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

- A service with several protocols has parts, such as `dns` with `dns-tcp` and `dns-udp`.
- A service of your own takes the place of a known one with the same name, also in groups.
- Known services are not in the configuration file. New ones come with updates of the firewall. A firewall
  that a central server manages must know a service too, so update it before you share policies with new names.
- Ports can only say so much: `teams` or `zoom` cover sound and video, and the rest of these goes over `https`.
  To allow or stop a program on any port, name an [app](apps.md).
- `ftp` is only the control connection. Files travel over ports that the server chooses, so add those of
  your server.

## Policies

=== "Web interface"

    **Policies and objects › Policies**: **Add policy**, or **Add** in a zone pair. Every pair of zones has its
    place, also when nothing is allowed there yet. Drag a policy by the dots in front of it to change the
    order, or press the arrow keys there. A menu that lacks what you need has **New…** at its end.

    A policy starts small. The buttons after **Add** add a part, such as servers or intrusion prevention.
    In the list, a click on a part opens its detailed settings, and a link there leads back to the policy.

    ![A policy for guests](images/gui/policies/policies+guest-web.png)

    The **Zone map** above the list shows who may reach whom: a line for each zone where traffic comes from, a column
    for each where it goes. Green names the allowed services, red is denied, and the number is the hit count. Click a
    field to see only the policies of that pair, or a zone for all from it or to it. Each zone has its own colour in
    the map and the list. Pairs without policies stand together at the end of the list.

    Much can change in the list itself, without the dialog. All of it goes into the draft:

    - The switch in front of a policy turns it off and on again.
    - Point at the source, destination, service, action or checks and click the pencil to change only that.
      When a new action makes other parts useless, it says which ones go.
    - The three dots at the end, or a click with the right button, add a policy above or below, make a copy
      that is turned off, show the policy in the log, or delete it.
    - Click a row to choose it, and others with Ctrl, ⌘ or Shift, to turn them all off or delete them.
    - Point at an object or a service to see what is in it.
    - **By sequence** shows all policies in one numbered list, as the firewall checks them, instead of by zones.

    ![The list of policies](images/gui/policies/policies.png)

    ![Changing the checks of a policy in the list](images/gui/policies/_in-list.png)

=== "Command line"

    ```
    fw# set policy guest-web from guest to outside service web action allow log
    fw# set policy no-servers from guest to inside destination servers action reject
    fw# move policy no-servers before guest-web
    ```

- They are checked from top to bottom, and the first match decides. **What matches none is blocked.** The **implicit
  deny** at the end of each group says so. Only its logging can be changed, for example when it fills the log.
- `deny` drops silently, `reject` tells the sender. Answers to allowed connections always pass.
- An empty field means any. Several entries in one field mean one of them.
- `log` writes an entry for each new connection.
- A commit decides about new connections. Those already allowed go on until they close, or until
  `clear connections`.
- `show policies` counts the matches and tells when the last one was, and `disabled` skips a policy without
  deleting it. The [security check](security-check.md) names policies that are not used or allow too much.

What else a policy can do:

| Part | What it does | See |
| --- | --- | --- |
| `send-to` | Port forward: passes the traffic on to one server inside. Load balancer: shares it among several, also as a reverse proxy | [Published services](published-services.md), [Port forwards](home-network.md#port-forwards) |
| `web-firewall` | Looks for attacks in requests to a website | [Web application firewall](web-firewall.md) |
| `ips` | Looks for attacks in any traffic | [Intrusion prevention](intrusion-prevention.md) |
| `antivirus` | Scans downloads for malware | [Malware scanning](malware-scanning.md) |
| `web-filter` | Chooses which websites it allows | [Web filter](web-filter.md) |
| `block-file-type` | Stops downloads of some kinds of files | [File types](file-types.md) |
| `tls` | Checks certificates, or opens encrypted connections for that | [SSL inspection](decryption.md) |
| `ai` | Takes requests to AI services to the AI gateway | [AI gateway](ai-gateway.md#programs-that-you-dont-set-up) |
| `tenant-restriction` | Lets only accounts of your company in to cloud services, set for each service | [Tenant restrictions](company-accounts.md) |
| `way-out` | Policy routing: chooses the line, router or tunnel | [Routing](routing.md), [SD-WAN](sd-wan.md) |
| `sender` | Source NAT: changes the address that the other side sees | [Below](#source-nat) |
| `guard` | DoS protection: limits each source, against floods and scans | [Floods and port scans](limits.md) |
| `during` | Schedule: holds only at some times | [Below](#policies-with-hours) |
| `user` | Only for some users | [Users and sign-in](users.md) |
| `app` | Only for some apps, on any port | [Apps](apps.md) |
| `tag`, `set-tag` | Reads or sets a mark | [Traffic and route tags](tags.md) |
| `dscp`, `bandwidth` | Matches DSCP, the priority mark of packets. Traffic shaping limits the speed or gives priority | [Bandwidth and priority](bandwidth.md) |

To see what would happen to a connection, ask. Nothing is sent:

=== "Web interface"

    **Traffic and logs › Diagnostics**, part **Policy lookup** It can also try the draft before you commit.

    ![Which policy decides](images/gui/policies/troubleshoot~policy-lookup.png)

=== "Command line"

    ```
    fw> test policy from 192.168.1.10 to 203.0.113.80 protocol tcp port 443
    ```

## Only log, to find something

A policy with the action `continue` decides nothing, but its [limits](limits.md) hold. It writes to the log and leaves the decision to the
policies below, so it can stand anywhere while you look for something. With a keyword you find just its
entries:

=== "Web interface"

    **Policies and objects › Policies**: **Add policy** with **Continue**, and a word of your own as **Log prefix**.
    Then a click on the word in the list opens the log with these entries.

    ![A policy that only logs](images/gui/policies/policies+find-printer.png)

=== "Command line"

    ```
    fw# set address printer value 192.168.1.50
    fw# set policy find-printer from guest to inside destination printer action continue log log-keyword printer
    fw# move policy find-printer before no-servers
    fw# commit
    fw> show log keyword:printer
    ```

A keyword works on every policy that logs. Remove the policy when you are done, or give it `disabled`.

## Policies with hours

A [time range](time-ranges.md) is a list of times in the week or month, or of dates. A policy with `during` holds
only then, and is skipped at other times. With this, children reach the sites for school at any time, and
everything else only after lessons and on weekends:

=== "Web interface"

    1. **Policies and objects › Time ranges**: **Add time range** `free-time` with one period for the afternoons and one for the weekend.
    2. **Policies and objects › Policies**: **Add policy** for the sites that are always allowed.
    3. Below it, **Add policy** for everything else, and add the part **Schedule**.

    ![After school and on weekends](images/gui/policies/time-ranges+free-time.png)

    ![The policy for the free time](images/gui/policies/policies+kids-free.png)

=== "Command line"

    ```
    fw# set interface eth3 mode static address 192.168.30.1/24
    fw# set zone kids interface eth3 access dns
    fw# set address school type dns value www.khanacademy.org value www.wikipedia.org
    fw# set time-range free-time period afternoon day monday day tuesday day wednesday day thursday day friday start 15:30 end 20:00
    fw# set time-range free-time period weekend day saturday day sunday
    fw# set policy kids-school from kids to outside destination school action allow
    fw# set policy kids-free from kids to outside during free-time action allow
    ```

- **When the time ends, open connections end too**, within about half a minute, unless another policy allows them. So a film or
  a game stops, and does not run on until it is closed.
- An end before the start is on the next day, such as `start 20:00 end 07:00`.
- Several time ranges in one policy mean one of them.
- To block at some times, put a policy with `deny` and `during` above the one that allows.
- A time range says when a policy holds. A [schedule](monitoring.md#schedules) runs something at a time.

## Rule sets

Rules that are the same in many places, such as which name servers may be used, belong in a rule set. One
policy with the action `apply` runs the set at its place, and what the set does not decide goes on with the
policies below:

=== "Web interface"

    1. **Policies and objects › Rule sets**: **Add rule set**, then add its policies. Leave the zones empty, so they are those of the place where the set is applied.
    2. **Policies and objects › Policies**: **Add policy** with **Jump to rule set** in each group that needs it. The arrow in front shows the rules inside.

    ![A rule set](images/gui/policies/rule-sets.png)

=== "Command line"

    ```
    fw# set address name-servers value 9.9.9.9 value 149.112.112.112
    fw# set rule-set dns-baseline policy ours destination name-servers service dns action allow
    fw# set rule-set dns-baseline policy others service dns action reject
    fw# set policy guest-dns from guest to outside action apply rule-set dns-baseline
    fw# move policy guest-dns before guest-web
    ```

- A change of the set counts everywhere at once. Its page lists where it is applied, so look there first.
- The policy that applies it can narrow it, for example with `source` or `during`.
- Each place counts its own matches, as `guest-dns.others`.
- A rule set cannot apply another one, and its rules cannot have a port forward, a load balancer, policy routing or source NAT.

## Source NAT

A new firewall shares its internet address among all devices. That is a **standard**: it says what usually
happens between two zones, so that not every policy has to say it. A standard can choose source NAT, policy routing and
the intrusion prevention. A policy that says something else comes first.

=== "Web interface"

    **Policies and objects › Policies**, part **Zone defaults**. The view **NAT** shows
    everything that changes addresses, without the other policies. For one exception, add the part **Source NAT** to a policy.

    ![The zone defaults](images/gui/policies/policies~zone-defaults.png)

    ![All NAT in one view](images/gui/policies/policies.addresses.png)

=== "Command line"

    ```
    fw# set standard internet to outside sender use outgoing
    fw# set address partner value 203.0.113.0/28
    fw# set policy partner-unchanged from inside to outside destination partner action continue sender use keep
    fw# move policy partner-unchanged before inside-to-internet
    ```

- `outgoing` is the address of the interface where the traffic leaves, `address` another one, and `keep` leaves
  the sender as it is, such as towards a VPN.
- Another line in the zone `outside` needs nothing more.
- An action of `continue` with a part, as here, chooses only that part. The policies below still decide.
- IPv6 needs none of this. For lines without a prefix, see [IPv6](ipv6.md), and to swap whole networks, see below.

## Swap whole networks

Two networks of the same size can stand for each other, address by address (NETMAP, and NPTv6 for IPv6). Every
device keeps an address of its own and can be reached under it from the other side. This helps when two sites use the
same network, or when IPv6 addresses inside should stay the same with every provider:

=== "Web interface"

    **Policies and objects › Policies**, view **NAT**: **Add NAT mapping** under **1:1 NAT (NETMAP)**.

    ![A network that others see under other addresses](images/gui/policies/policies.addresses+partner-net.png)

=== "Command line"

    ```
    fw# set network-translation partner-net to outside inside 192.168.1.0/24 outside 10.11.1.0/24
    ```

Here `192.168.1.10` appears as `10.11.1.10` in the zone `outside`, and answers there under that address. Policies
still decide who may connect.

## Coming from an earlier version

Source NAT, port forwards, policy routes and published services had lists of their own. The update turns
them into policies, standards and [load balancers](load-balancer.md) that do the same, in
the same order. The configuration file changes with the first commit after the update, and an
earlier version cannot read the new file. If you [go back](updates.md), the configuration from before the update comes back too.

## Fast path

Once the policies have allowed a connection, its packets skip most of Linux and go through the flow
table of the kernel. Traffic that is still being inspected, shaped or limited does not. `show
connections` lists what is open.

## A policy from traffic that you see

In **Traffic and logs › Live traffic**, the log and the reports, **Block** and **Allow** make a policy with the objects it needs. On the
command line, say what the traffic is. The policy goes into the draft:

```
fw# policy-from-traffic block from inside to outside device 192.168.1.31 site example.com
fw# policy-from-traffic allow from guest to inside address 192.168.1.50 port "tcp 631"
```
