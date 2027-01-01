# Quarantine

<!-- pictures: set ips enabled -->

Cuts a device off for a while when it attacks others, before the damage spreads.
A computer with malware tries to infect the rest within minutes, often while
nobody looks. Quarantine is off until you turn it on:

=== "Web interface"

    1. **Protection › Quarantine**: choose **On**. This picks the zones that are not the way to the internet.
    2. Under **Settings**, change the zones, and add address objects to **Never in quarantine** for servers you cannot miss.
    3. **Protection › Intrusion prevention** finds the attacks, so turn it on as well.

    ![The page Quarantine](images/gui/quarantine/quarantine.png)

=== "Command line"

    ```
    fw# set quarantine enabled zone inside minutes 60
    fw# set address backup-server value 192.168.1.10
    fw# set quarantine exception backup-server
    fw# commit
    fw> show quarantine
    ```

## What a device in quarantine can do

- It keeps its address and stays on its network, but reaches nothing through the
  firewall, and nobody reaches it. Its open connections end at once.
- It can still open the web interface and SSH of the firewall, if its zone may. So
  an administrator who is cut off by mistake can undo it.
- `allow` names address objects that it still reaches, such as an update server.
  A policy must allow that too.
- Devices on the same network reach each other through the switch, which the
  firewall does not see. Put devices you trust less in a zone of their own, or
  [block it at the switch](#block-it-at-the-switch-too).
- Turning quarantine off does not forget anybody: a device whose time is not over is cut
  off again when you turn it back on. Release it to let it go.
- A device is known by its hardware address, so another IP address does not
  help it. Behind another router only the IP address is known.

## Block it at the switch too

With [connected switches and access points](switches.md), the device can lose its
own network as well, so it can't infect its neighbours:

=== "Web interface"

    **Protection › Quarantine**: under **Settings**, turn on **Also block at switches and access points**.

    ![Blocking at the switch too](images/gui/quarantine/quarantine~settings.png)

=== "Command line"

    ```
    fw# set quarantine at-switch
    fw# commit
    ```

It then reaches nothing at all: not what `allow` names, and not the web interface
of the firewall. So release it from another device, or wait until its time is over.
The block starts within seconds of the quarantine, and up to a few minutes later if
the controller does not answer. It works with UniFi (an older version needs a local account), Omada,
MikroTik, Meraki, Nebula, and for Wi-Fi OpenWrt. With the others, only the firewall cuts it off.

## What puts a device there

- An attack that intrusion prevention finds in what the device sends, with
  severity major or critical. `severity` changes that. It does not matter whether
  the policy stops attacks or only reports them.
- With `reason threat`, also an attempt to reach an address on a list of
  [threat blocking](threat-blocking.md). Name `reason attack` as well to keep
  both. A list can have an address that harmless sites share, so try it with
  alerts first.
- With `reason decoy`, a connection to a [decoy](decoy.md).
- With `reason dns`, a tunnel or many random names that the
  [DNS filter](dns-filtering.md#suspicious-questions) finds.
- With `reason country`, `volume` or `scan`, [unusual behaviour](unusual-behaviour.md) of
  that kind. Watch its alerts for some weeks first. `scan` and `flood` also count what
  goes over the [limits of a policy](limits.md).
- You, with **Add device** on the page:

    ```
    fw> quarantine add 192.168.1.20 minutes 120 for "Opened a strange mail"
    ```

The time counts from the last attack. A server that is attacked from the internet
does not go into quarantine, only a sender does. The firewall itself, routers it
uses and exceptions never do. Another DNS server inside that asks for all
devices is best made an exception too.

## Letting a device back

Press **Release** next to it, or:

```
fw> quarantine release 192.168.1.20
```

For an hour after that, nothing the firewall finds puts it back, so there is time
to look. By hand it can go back at any time.

## Alerts

[Alerts](monitoring.md) have two kinds of events for this, which also work while
quarantine is off:

- `attack`: intrusion prevention found a major or critical attack in what a device
  inside sends, or one from outside that it did not stop, or somebody connected to
  a [decoy](decoy.md), or a device [asked for names](dns-filtering.md#suspicious-questions) as malware does. At most one an hour for
  each sender, and 20 for all of them. The log has every attack.
- `quarantine`: a device was cut off, or is back.

The members of a [cluster](cluster.md) know the same devices, so quarantine goes
on when the other one takes over.
