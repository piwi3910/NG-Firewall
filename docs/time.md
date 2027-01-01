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

`show time` and **System › Time** tell which source the clock follows, how far it can be off, how each source does and
which devices asked:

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

- It does not speak the Precision Time Protocol (PTP) on the network, only NTP. It can use a clock that a
  network card or the host keeps.
- Receivers that only speak a language of their maker, and radio clocks such as DCF77, do not work.
