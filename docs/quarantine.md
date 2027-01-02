# Quarantine

<!-- pictures: set ips enabled; set antivirus enabled; set decoy enabled address 192.168.1.250; set controller home type unifi address 192.168.1.2 username firewall password example -->

Cuts a device off for a while when it shows signs of a compromise, before the damage
spreads. A computer with malware tries to infect the rest within minutes, often while
nobody looks. Rules decide which detections count and what happens then, and overrides
make exceptions for single devices.

## Turn it on

=== "Web interface"

    1. **Protection › Quarantine**: choose **On**, or **Monitor only** to [watch first](#monitor-first).
    2. Check **Monitored zones** under **Settings**. The firewall picks the zones that do not lead to the internet.
    3. Turn on what detects something, at least **Protection › Intrusion prevention**. A rule names its triggers that are
       unavailable, because the feature behind them is off.

    ![The page Quarantine](images/gui/quarantine/quarantine.png)

=== "Command line"

    ```
    fw# set quarantine enabled
    fw# commit
    fw> show quarantine
    ```

The first time, this adds three things to the draft, which you can change before you commit:

- The internal zones, unless you chose zones yourself.
- An override with the name `administrator` for the device you work on, so that you do not lock yourself
  out. On the command line there is no such device.
- The starter rules:

| Rule | Triggers | What happens |
| --- | --- | --- |
| `honeypot` | One connection to a [honeypot](decoy.md) | Isolate, longer each time |
| `critical-attacks` | One outbound attack of critical severity | Isolate, longer each time |
| `malware` | An infected file | Restrict to the internet, longer each time |
| `repeated-attacks` | Three outbound attacks of major severity or higher in 10 minutes | Isolate, after approval |
| `threat-feeds` | Five connections to addresses on [threat feeds](threat-blocking.md) in an hour | Alert |
| `suspicious-behaviour` | DNS tunnels, scans, floods, unusual uploads, failed sign-ins | Alert |

Only what hardly has another explanation acts by itself. The others have harmless causes as well, so
look at their alerts for some weeks before you choose a stronger action.

A configuration from before there were rules keeps working in the same way. Its triggers become the rule
`detections`, and its exempt devices the override `exceptions`. **Add starter rules** below the list adds
the others.

## Monitor first

With **Monitor only**, the rules raise alerts that say what they would do, and cut nobody off. Devices that you
quarantine yourself are still cut off.

=== "Web interface"

    **Protection › Quarantine**: choose **Monitor only**. Choose **On** when the alerts are right.

=== "Command line"

    ```
    fw# set quarantine monitor
    fw# commit
    ```

## See what the rules would do

The firewall records detections also while quarantine is off. The preview applies the rules in your draft to
those of the last 7 days, so you see the effect of a rule before you commit it. While quarantine is off, and has no
rules, it uses the starter rules.

=== "Web interface"

    **Protection › Quarantine**, part **Preview**.

    ![What the rules would have done](images/gui/quarantine/quarantine~preview-last-7-days.png)

=== "Command line"

    ```
    fw> show quarantine preview
    ```

## Rules

Rules are evaluated from top to bottom for each detection. The first one that matches and has reached its
threshold decides.

=== "Web interface"

    **Protection › Quarantine**, part **Rules**: press **Add quarantine rule**. Drag the rules to change their order.

    ![A rule for scans](images/gui/quarantine/quarantine+guest-scans.png)

=== "Command line"

    ```
    fw# set quarantine rule guest-scans trigger scan trigger flood
    fw# set quarantine rule guest-scans count 2 within-minutes 30
    fw# set quarantine rule guest-scans zone inside action isolate minutes 240 escalate
    fw# move quarantine rule guest-scans before threat-feeds
    fw# commit
    ```

- `severity` is the least severity of an attack that counts, `major` if you name none. `category` limits attacks to
  some classifications of signatures, such as `"A Network Trojan was detected"`.
- `count` and `within-minutes` are the threshold: so many detections of one device within this time.
- `zone`, `device` and `user` limit the rule to some devices. Users are those who are
  [signed in](users.md) at the device.

### Triggers

| Trigger | What was detected | Needs |
| --- | --- | --- |
| `attack` | An attack in what the device sends, stopped or not | [Intrusion prevention](intrusion-prevention.md) |
| `threat` | An attempt to reach an address on a threat feed | [Threat blocking](threat-blocking.md) |
| `malware` | The device transferred an infected file | [Malware scanning](malware-scanning.md) |
| `decoy` | A connection to a honeypot | [Honeypot](decoy.md) |
| `dns` | A tunnel or many random names | [DNS filtering](dns-filtering.md#suspicious-questions) |
| `scan` | Contact with many devices or ports | [Unusual behaviour](unusual-behaviour.md) or [limits of a policy](limits.md) |
| `flood` | More connections than a policy allows | [Limits of a policy](limits.md) |
| `country`, `volume` | A new country, or far more uploads than usual | [Unusual behaviour](unusual-behaviour.md) |
| `sign-in` | Repeated failed sign-ins to the firewall | |
| `new-device` | A device that was never seen before | [Devices](devices.md) |

A server that is attacked from the internet does not go into quarantine, only a sender inside does.

### Actions

| Action | The device reaches |
| --- | --- |
| `alert` | Everything, and you get an alert |
| `restrict` | Only the internet, and DNS and NTP of the firewall. Nothing inside |
| `isolate` | Nothing through the firewall |
| `disconnect` | Nothing, as it is also blocked [at the switch](#block-it-at-the-switch-too) |

When something worse happens while a device is restricted, the stronger action takes over. A weaker one never does.

### Duration

The time counts from the last detection. A rule uses its own `minutes`, or those in the settings, which are 60 if you
enter none. With `escalate`, each earlier quarantine in the last 30 days doubles the time, up to 7 days. Those that
somebody released do not count.

### Approval

A rule with `approval` raises an alert and waits. Until somebody approves, the device goes on as usual. A request
ends after 24 hours. After you decline one, no rule asks about this device or cuts it off for 24 hours.

=== "Web interface"

    **Protection › Quarantine**, part **Pending approval**: press **Approve** or **Decline**.

    ![A device that waits for approval](images/gui/quarantine/quarantine~pending-approval.png)

=== "Command line"

    ```
    fw# set quarantine rule repeated-attacks trigger attack count 3 within-minutes 10 action isolate approval
    fw# commit
    fw> quarantine approve 192.168.1.44
    fw> quarantine decline 192.168.1.44
    ```

## Overrides

An override makes the rules do less for some devices, for all rules or only those you name:

- `exempt`: the rules skip the device. If the override is for all rules, nobody can quarantine it by hand either.
- `alert`: the rules only raise alerts.

=== "Web interface"

    **Protection › Quarantine**, part **Overrides**: press **Add override**. **Override** next to a device in the other
    lists fills in the device.

    ![An override for a scanner](images/gui/quarantine/quarantine+security-scanner.png)

=== "Command line"

    ```
    fw# set quarantine override security-scanner device 192.168.1.60 rule suspicious-behaviour action exempt
    fw# set quarantine override security-scanner reason "Monthly scan" until 2027-12-31T00:00:00Z
    fw# commit
    ```

Devices are address objects, IP addresses, networks or hardware addresses. An IP address covers the whole device that has it,
with its IPv6 addresses. After **Expires**, the override has no effect and the list marks it. The list also says who
added it and when. An override also releases a device that is in quarantine now, for as long as it holds.

## Protected infrastructure

Rules only raise an alert for devices that the others depend on:

- The firewall itself and routers it uses. Nobody can quarantine these.
- Switches and access points of [connected controllers](switches.md), and the controllers.
- Internal DNS, DHCP relay, NTP, authentication, log and backup servers that the configuration names by address, or by a name
  under **DNS**.

The page lists them. You can still quarantine them yourself, except for the first kind. Add an override for other servers that you cannot miss.

To let rules act on them too, turn **Alert only for infrastructure** off, or use `set quarantine protect-infrastructure false`.

## What a device in quarantine can do

- It keeps its address and stays on its network, but reaches nothing through the
  firewall, and nobody reaches it. Its open connections end at once. A restricted device still reaches the internet.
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

### What the user sees

With **Show a block page to isolated devices**, which the starter settings turn on, the browser of an isolated device shows
that it is isolated, until when, and your text. The page does not say why, because that would help an attacker.

=== "Web interface"

    **Protection › Quarantine**, part **Settings**: **Text on the block page**.

=== "Command line"

    ```
    fw# set quarantine notice notice-text "Call the help desk, extension 100"
    fw# commit
    ```

Phones and computers open the page by themselves, as they do on a guest network. Websites with TLS can't show
it, because the firewall has no certificate for them, so they show an error. Every DNS query of the device over IPv4 or
IPv6 gets the address of the page meanwhile. A device that is blocked at the switch sees nothing.

## Block it at the switch too

With [connected switches and access points](switches.md), the device can lose its
own network as well, so it can't infect its neighbours. Choose the action **Disconnect** in a rule, or do it for every isolated device:

=== "Web interface"

    **Protection › Quarantine**: under **Settings**, turn on **Enforce isolation on switches and access points**.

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

## Quarantine a device manually

=== "Web interface"

    **Protection › Quarantine**: press **Quarantine device**.

    ![Quarantine a device](images/gui/quarantine/quarantine!quarantine-device.png)

=== "Command line"

    ```
    fw> quarantine add 192.168.1.20 action restrict minutes 120 for "Opened a strange mail"
    ```

This works at once, without a commit. **Change** extends the time or picks another action:

```
fw> quarantine change 192.168.1.20 minutes 480 action isolate
```

## Letting a device back

Press **Release** next to it, or:

```
fw> quarantine release 192.168.1.20
```

For an hour after that, nothing the firewall finds puts it back, so there is time
to look. By hand it can go back at any time.

## History

The page lists each quarantine and each request of the last 90 days, with its rule, its end and who ended it, up to 20
for each device.

=== "Web interface"

    **Protection › Quarantine**, part **History**.

    ![Earlier quarantines](images/gui/quarantine/quarantine~history-last-90-days.png)

=== "Command line"

    ```
    fw> show quarantine history
    fw> show quarantine history 192.168.1.44
    ```

## Alerts

[Alerts](monitoring.md) have two kinds of events for this:

- `attack`: intrusion prevention found a major or critical attack in what a device
  inside sends, or one from outside that it did not stop, or somebody connected to
  a [decoy](decoy.md), or a device [asked for names](dns-filtering.md#suspicious-questions) as malware does. At most one an hour for
  each sender, and 20 for all of them. The log has every attack. This works while quarantine is off too.
- `quarantine`: a device was cut off or is back, a rule waits for approval, or a rule only alerts. The log has them with
  `part:quarantine`.

The members of a [cluster](cluster.md) know the same devices, so quarantine goes
on when the other one takes over.
