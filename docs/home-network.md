# Set up a home network

From a fresh installation to a firewall that replaces the router at home. Each part stands
alone, so skip what you do not need.

The examples use `eth0` for the internet port and `eth1` for the inside. Yours have other names,
which `show interfaces` lists. Everything here is also in the web interface: the pages under
Network have the same settings.

Start with `configure`. Nothing changes until `commit`, and a commit goes back by itself after
5 minutes unless you type `confirm`. See [Changing the configuration](configuration.md).

## Internet with PPPoE

```
fw# set interface eth0 mode none
fw# delete interface eth0 request-prefix
fw# set interface dsl type pppoe parent eth0 mode none username "name@provider" password "secret" request-prefix 56
fw# delete zone outside interface eth0
fw# set zone outside interface dsl
fw# set interface eth1 prefix-from dsl
```

- **The provider uses a VLAN**, as many fiber lines do: make the VLAN first, and use it as the
  parent.

    ```
    fw# set interface wan35 type vlan parent eth0 vlan-id 35 mode none
    fw# set interface dsl parent wan35
    ```

- `request-prefix` asks for IPv6 for your networks. 56 is usual, some providers give 48 or 64.
  Leave it out, and `prefix-from` too, when the provider has no IPv6.
- The firewall lowers the size of packets by itself, as PPPoE needs.
- While it does not connect, the pages Overview and Interfaces and `show interfaces` say why, such as a
  password the provider refuses.
- `show interfaces` tells whether the line is up and which address it got.

## Internet with a fixed address

```
fw# set interface eth0 mode static address 198.51.100.10/24
fw# delete interface eth0 request-prefix
fw# delete interface eth1 prefix-from
fw# set route 0.0.0.0/0 gateway 198.51.100.1
```

With DHCP, such as from a cable provider, there is nothing to do.

## Change the inside network

Do this in one commit:

```
fw# delete interface eth1 address 192.168.1.1/24
fw# set interface eth1 address 10.0.10.1/24
fw# set dhcp eth1 start 10.0.10.100 end 10.0.10.249
fw# commit
```

Your computer loses the connection, because its address is from the old network. Unplug the cable
for a few seconds so it asks for a new one, connect to the new address and type `confirm`. If that
takes longer than 5 minutes the old network comes back. `commit confirmed 15` gives you more time.

## VLANs

One VLAN for each group of devices keeps them apart. The switch and the access points must use the
same numbers. This makes one for guests that reaches only the internet:

```
fw# set interface guest type vlan parent eth1 vlan-id 20 mode static address 192.168.20.1/24
fw# set interface guest prefix-from dsl
fw# set zone guest interface guest access dns access ping
fw# set dhcp guest start 192.168.20.100 end 192.168.20.249
fw# set policy guest-to-internet from guest to outside action allow
```

For devices such as cameras and televisions, make another one the same way, and let the inside
reach them:

```
fw# set interface things type vlan parent eth1 vlan-id 30 mode static address 192.168.30.1/24
fw# set zone things interface things access dns access ntp
fw# set dhcp things start 192.168.30.100 end 192.168.30.249
fw# set policy things-to-internet from things to outside service web action allow
fw# set policy inside-to-things from inside to things action allow
```

Zones without a policy between them do not reach each other. A guest page with terms or vouchers is
[described here](guest-wifi.md).

## Several ports as one network

A bridge makes a small switch of the ports. Policies apply to what enters or leaves the bridge, not
between its ports.

```
fw# set interface eth2 mode none
fw# set interface eth3 mode none
fw# set interface lab type bridge mode static address 192.168.40.1/24 member eth2 member eth3
fw# set zone lab interface lab access dns
```

`type bond` joins ports to one faster or safer connection to a switch, with LACP or as a backup.

## Fixed addresses and names

```
fw# set dhcp eth1 reservation nas mac 00:11:22:33:44:55 address 192.168.1.10
fw# set dns host nas address 192.168.1.10
```

Devices that got an address by DHCP and tell their name are known in DNS under that name already.
`show leases` lists them. Further DHCP options go under `option`, such as `option 66` for telephones.

## DNS

The firewall answers DNS for zones with `dns` access, and asks 9.9.9.9 and 1.1.1.1 unless you change
`dns forwarder`. To hide the questions from the provider, ask over TLS:

```
fw# set dns encrypted-forwarder dns.quad9.net address 9.9.9.9 address 149.112.112.112
fw# set dns forward-domain corp.example server 10.20.0.53
```

With an encrypted forwarder nothing goes out unencrypted any more, except questions for the time
servers, because encryption needs the right time. `forward-domain` asks another server for one
domain, such as the one of a company behind a VPN. Blocking advertising and malware is
[DNS filtering](dns-filtering.md).

## Port forwards

A port forward needs two parts: where the traffic goes, and a policy that allows it.

```
fw# set address nas value 192.168.1.10
fw# set service game protocol udp port 27015
fw# set destination-nat game from outside protocol udp port 27015 target 192.168.1.10
fw# set policy game from outside to inside destination nas service game action allow
```

For websites, a [published service](published-services.md) is better: it takes care of the
certificate and can look for attacks.

## Calls and games on a busy line

Traffic shaping keeps delays short while somebody downloads:

```
fw# set shaping dsl download-mbit 900 upload-mbit 450
```

Use 90 to 95 percent of what a speed test shows. Shaped traffic does not take the fast path, so a
line of 1 Gbit/s needs a processor that can keep up. Test the speed again afterwards.

## A name for your address

```
fw# set dynamic-dns home.example.com interface dsl provider cloudflare password "the API token"
```

`provider dyndns2` works with No-IP, Dynu and many others, and `url` calls an address of your own.
`show dynamic-dns` tells how the last update went.

## Printers, Chromecast and AirPlay in another network

```
fw# set mdns interface eth1 interface things
```

Devices then see each other across these networks. A policy must still allow the connections.

## Television of the provider

For IPTV that uses multicast, name where it comes in and where the receivers are, and allow it:

```
fw# set igmp-proxy upstream dsl downstream eth1
fw# set address multicast value 224.0.0.0/4
fw# set policy television from outside to inside destination multicast action allow
```

Many providers send it in a VLAN of its own. Then make that VLAN an interface in a zone of its own
and use it as `upstream`.

## Know when something breaks

```
fw# set alert me type email recipient me@example.com sender fw@example.com server smtp.example.com:587 username me password "app password"
fw# commit
fw# exit
fw> test alert me
```

`type webhook` calls a web address instead. `event` limits what you hear about. More in
[Monitoring and alerts](monitoring.md).

## Replace the router you have

1. Set everything up while the firewall is behind the old router, and test it with one computer.
2. Make a [copy of the configuration](configuration.md#make-a-copy).
3. Note the login for PPPoE and the VLAN number of the provider. Often the old router shows them.
4. Move the internet cable to the firewall and commit the settings of the line. Some providers
   remember the old router: turn their modem off for a few minutes.
5. Check with `show interfaces`, a speed test, and a page such as test-ipv6.com.

To go back, connect the old router again. Nothing in it has changed.

## What to turn on next

[Threat blocking](threat-blocking.md) and [DNS filtering](dns-filtering.md) take a minute each.
[Phones on the way](vpn.md) connect with a QR code. [Intrusion prevention](intrusion-prevention.md)
needs more memory and processor.
