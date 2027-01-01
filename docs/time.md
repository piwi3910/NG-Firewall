# Time

The firewall keeps its own clock right and gives the time to your network (NTP). Certificates, sign-in with
codes, schedules and logs all need the right time.

A new firewall follows the time servers of Debian. Nobody may ask it for the time until you say so.

## Give the time to your network

=== "Web interface"

    **System › Time**, part **Who may ask this firewall**: choose the zones, here `inside`.

    ![The zones that may ask](images/gui/time/time~who-may-ask-this-firewall.png)

=== "Command line"

    ```
    fw# set zone inside access ntp
    ```

Devices that get their address from this firewall learn by themselves that it has the time, with IPv4 and with
IPv6. Others need its address as their time server.

Some devices ask a fixed server on the internet and cannot be changed. The firewall can answer those as well:

=== "Web interface"

    **System › Time**, part **How the network gets it**: turn on **Also answer devices that ask another time server**, then
    **Save to draft**.

    ![How the network gets the time](images/gui/time/time~how-the-network-gets-it.png)

=== "Command line"

    ```
    fw# set ntp intercept
    fw# set ntp keep-serving
    ```

- With `keep-serving` devices also get the time when no source has ever answered, such as in a network without
  internet. They then agree with each other, even if the time is wrong.
- A device that asks more often than every two seconds for a while gets only some answers.

## Follow other time servers

The plain time servers need only a name or address. A time server that signs or encrypts its answers is a time source:

=== "Web interface"

    1. **System › Time**, part **Keys**: **Add key** with the number, the method and the secret that the other side gave you.
    2. **Other time sources**: **Add time source** of the kind **Time server**, and choose the key.
    3. For a server with NTS, turn on **Encrypt and check the answers** instead. It needs no key.

    ![A time server with NTS](images/gui/time/time+cloudflare.png)

=== "Command line"

    ```
    fw# set ntp server 0.debian.pool.ntp.org
    fw# set time-key 5 type sha256 secret "the secret both sides know"
    fw# set time-source office type server address 192.0.2.10 key 5
    fw# set time-source cloudflare type server address time.cloudflare.com nts
    ```

Use at least three servers, so the firewall notices one that is wrong. As soon as one source is signed or
encrypted, sources without that can no longer outvote it.

## A GPS receiver or another clock

With a receiver of its own the firewall has the right time without the internet, and is a time server of
stratum 1.

=== "Web interface"

    1. Plug the receiver into a USB or serial port. The antenna needs a view of the sky.
    2. **System › Time**, part **Other time sources**: **Add time source** and choose the receiver from the list.
    3. After the commit, **Receivers and clocks** shows the satellites. The first time takes some minutes.

    ![A GPS receiver](images/gui/time/time+roof.png)

=== "Command line"

    ```
    fw> show time devices
    fw> configure
    fw# set time-source roof type gps device /dev/ttyACM0
    fw# commit
    ```

| Type | What it is | Right to within about |
| --- | --- | --- |
| `gps` | A receiver for GPS, Galileo, GLONASS or BeiDou that speaks NMEA, as nearly all do. The speed of the port is found by itself | half a second, or less with the right `offset-ms` |
| `gps` with a pulse | A receiver that also marks each second (PPS), on the carrier line (DCD) of the same cable, which is found by itself, or as a `pulse-device` | a millisecond on USB, some microseconds on a serial port or pin |
| `pulse` | Only the pulse, such as from an atomic clock. Another source must say which second it is | the same |
| `clock` | A hardware clock (PTP) that something else keeps right, such as the clock of the host for a virtual machine | microseconds |

- Without a pulse, the message of a receiver comes late by a time that differs between models. The firewall
  knows this, so time servers count more while they answer. To use such a receiver alone, look in
  `show time` how far the clock is ahead of it, and set that in milliseconds as `offset-ms`.
- Most USB receivers have no pulse. Those with a serial cable and a DCD line do.
- The clock in a network card is only right if something sets it. Do not choose it otherwise.
- Unplugging a receiver does no harm. The others go on, and it counts again when it is back.
- In a [cluster](cluster.md) each member has its own clock. A receiver only helps the member it is connected
  to, and the other one reports it as missing. Let that one use time servers.

## Precise time with PTP

<!-- pictures: set interface eth2 mode dhcp -->

NTP is right to within a millisecond or so on a local network. The Precision Time Protocol (PTP, IEEE 1588) is made
for devices that need more, such as sound and video over the network (AES67, Dante, SMPTE ST 2110), measuring equipment,
machines and mobile radio. The firewall can follow a PTP server, which is also called a grandmaster, and can be one.

How exact it is depends on where the time of each packet is noted:

| Time stamps | Where | Right to within about |
| --- | --- | --- |
| hardware | In the network card, which has a clock of its own | a microsecond, often less |
| software | In the kernel, when the card can't do it | some tens of microseconds, more under load |

The firewall looks at each port and uses hardware wherever the card can. Most Intel cards for servers and for
2.5 Gbit/s can, such as the X710, the I210 and the I226. Cheap cards often can't. To see what yours do:

=== "Web interface"

    **System › Time**: the menu **Interface** of a time source or a PTP server says it for each port.
    **System › Hardware** lists the cards under **What it can do**.

=== "Command line"

    ```
    fw> show time ports
    ```

### Follow a PTP server

=== "Web interface"

    1. **System › Time**, part **Other time sources**: **Add time source** of the kind **PTP server on the network**.
    2. Choose the interface whose network has the server. The firewall finds it by itself.

    ![A PTP server as time source](images/gui/time/time+studio.png)

=== "Command line"

    ```
    fw# set time-source studio type ptp interface eth2
    ```

The PTP server counts next to all other sources. Keep some time servers, so the firewall notices when it is wrong.

### Be a PTP server

=== "Web interface"

    **System › Time**, part **Give precise time (PTP)**: **Add PTP server** and choose the interface. Sound over the network
    often wants the time 8 times a second.

    ![The firewall as PTP server](images/gui/time/time+eth1.png)

=== "Command line"

    ```
    fw# set ptp-server eth1 per-second 8
    ```

- This opens PTP on that interface and nothing else, so the zone needs no access for it.
- The clock of the network card follows the one of the firewall, which follows your time sources. With a
  [receiver that has a pulse](#a-gps-receiver-or-another-clock) the time itself is exact too. With time servers from the
  internet, the devices agree with each other very exactly, but all can be some milliseconds off.
- The firewall tells the devices how good its time is. With a receiver of its own it has class 6, and otherwise 248. With
  several PTP servers, devices take the one with the lowest `priority`, and then the best class.
- Also without any source the firewall gives the time, because many devices only need to agree with each other.
- An interface can be a client or a server, not both. Follow the time on one and give it on another.

### Settings that both sides share

| Setting | Meaning |
| --- | --- |
| `domain` | A number that keeps several PTP systems in one network apart. Usually 0 |
| `transport` | `ipv4`, `ipv6`, or `ethernet`, which needs no address |
| `delay` | `end-to-end` works with every switch. `peer-to-peer` needs switches that know PTP, or a direct cable |

A bridge can't tell when a packet leaves. Choose one of its ports with the transport `ethernet`.

Switches between the two sides add an error that changes with the traffic, unless they know PTP (boundary or transparent
clock). That is often more than the rest together.

## Encrypted requests from devices

Devices that know NTS can check that the time comes from this firewall. They need a name from a
[certificate](certificates.md) of the firewall, and ask on TCP port 4460 first:

=== "Web interface"

    **System › Time**, part **How the network gets it**: choose the certificate under **Certificate for encrypted requests**.

    ![The certificate for encrypted requests](images/gui/time/time~how-the-network-gets-it--nts.png)

=== "Command line"

    ```
    fw# set acme accept-terms
    fw# set certificate time domain time.example.com challenge http zone outside
    fw# set ntp certificate time
    ```

Devices that check a key instead use one of the keys above. The firewall also goes on answering requests without either.

## See that it works

`show time` and **System › Time** tell which source the clock follows, how far it can be off, how each source does,
what PTP does on each interface and which devices asked:

| State | Meaning |
| --- | --- |
| `followed` | The main source |
| `combined` | Counts too |
| `spare` | Right, but not needed |
| `wrong` | Disagrees with the others |
| `unsteady` | Its answers vary too much |
| `unusable` | It has not given enough good answers. Normal in the first minute |

An [alert](monitoring.md) about `time` comes when the clock has followed no source for 15 minutes, or a receiver
has not worked that long.

## What it cannot do

- PTP works on ports, VLANs and bonds, not on Wi-Fi, PPPoE, bridges or tunnels. A bond usually gets time stamps in software.
- PTP messages are not signed. Who is in the same network can pretend to be a better server, so use it only where you trust
  the devices.
- It speaks the default profile of PTP version 2, with multicast. It does not speak version 1, gPTP (IEEE 802.1AS, for AVB and
  TSN), the profiles for telecom and power, or unicast to a server in another network.
- It does not list the devices that use PTP, only how often they asked.
- VLANs on one port share the clock of the network card. If one of them follows a PTP server, the others use
  software.
- Receivers that only speak a language of their maker, and radio clocks such as DCF77, do not work.
