# Monitoring and alerts

<!-- pictures: set interface eth0 mode none; delete interface eth0 request-prefix; set interface dsl type pppoe parent eth0 username name@provider password secret request-prefix 56; delete zone outside interface eth0; set zone outside interface dsl; set interface eth1 prefix-from dsl -->

## What happens now

| Command | Page | Shows |
| --- | --- | --- |
| `show status` | Overview | Health, load, memory, problems |
| `show interfaces` | Overview | Links, addresses and traffic |
| `show report apps week` | Reports | [Websites, apps, devices and more](reports.md) on record |
| `show usage day` | Overview | Devices, apps and destinations with the most traffic |
| `show traffic` | Live traffic | Who uses the line now |
| `show connections` | Live traffic | What is open, the largest first |
| `show log follow` | Log | Decisions of policies, attacks, threats |
| `show alerts` | Alerts | Recent events |
| `show audit` | Audit record | Who signed in and changed what |

The overview has graphs of the last hour, day, week or month: traffic of each interface, decisions in
the log, processor, memory, connections and temperature. Click a device, an app, a destination or a
bar to see it in the log. Below them, it lists the interfaces with a link. **Not connected** and **All** show the others, and a line
below the list names those that are in a zone but have no link.

![The overview](images/gui/monitoring/overview.png)

![Live traffic](images/gui/monitoring/live.png)

The firewall itself keeps what the graphs show, for 31 days and never more than a few megabytes: the
longer ago, the coarser. Who uses the line is read from the open connections twice a minute, so very
short ones are missing. An app that is not known shows as its protocol and port, such as `tcp 443`.

## Search the log

=== "Web interface"

    **Log** follows what happens now. Choose a kind and a time, type words, or click a value on the
    left. Click a bar for its time, and an entry for its details: from there you get to
    its policy, and each value can become a filter. **All connections** also has what no policy logs,
    and from there you can [block it at once](reports.md#block-something-you-see).

    ![The log](images/gui/monitoring/log.png)

=== "Command line"

    ```
    fw> show log action:blocked source:192.168.1.0/24
    fw> show log follow policy:guest-web -port:53
    ```

An entry must have all words, in any place. A word can ask for one field:

| Word | Finds |
| --- | --- |
| `policy:guest-web`, `policy:none` | Decisions of a policy, or where none matched |
| `action:blocked` | Everything stopped. Also `allow`, `deny`, `reject`, `block` and `alert` |
| `source:192.168.1.0/24`, `destination:…`, `address:…` | An address or a network, `address` on either side |
| `device:tablet`, `user:ann`, `site:example.com`, `country:NL`, `from:guest`, `to:outside` | Who, and to where. Needs [reporting](reports.md) |
| `port:443`, `protocol:udp`, `app:youtube` | What the traffic was |
| `in:eth1`, `out:eth0`, `interface:eth0` | Where it came in or left |
| `signature:…`, `severity:critical`, `category:…`, `list:…` | Attacks and threats |
| `-port:53` | Leaves out what matches |
| `app:goo*` | What begins like this |
| `"link is down"` | Words that belong together |

The search looks at the latest 20,000 entries or more. To keep all of them,
[send them to a log server](telemetry.md).

To send logs, flows and measurements elsewhere, see [Telemetry](telemetry.md).

## Alerts

By mail or as a JSON message to a web address:

=== "Web interface"

    **Diagnosis › Alerts**: **Add alert**. After the commit, **Send a test** in the list tries it.

    ![An alert to a web address](images/gui/monitoring/alerts+ops.png)

=== "Command line"

    ```
    fw# set alert ops type webhook url https://chat.example.com/hooks/abc event link event service event threat
    fw# commit
    fw# exit
    fw> test alert ops
    ```

Without `event` you get everything: links that go down, services that stop, commits, failed
sign-ins, disks that fill up, drives that fail, monitors, power cuts, mobile connections that take over, devices that
reach for dangerous addresses, new versions, access that ends, modules and containers that stop
working, certificates, signatures that cannot be downloaded, SD-WAN lines and sites, members of a
cluster, managed firewalls, shared configurations, problems the assistant finds and SSH servers
with another key.

## Monitors

A monitor tests something again and again. It can switch routes and run actions:

=== "Web interface"

    1. **Diagnosis › Actions**: **Add action** for what shall happen.
    2. **Diagnosis › Monitors**: **Add monitor** with its actions.
    3. **Network › Static routes**: a route can use another gateway while the monitor is down.

    ![An action](images/gui/monitoring/actions+redial.png)

    ![A monitor](images/gui/monitoring/monitors+internet-ok.png)

    ![A route with a backup gateway](images/gui/monitoring/routes+10.20.0.0_16.png)

=== "Command line"

    ```
    fw# set action tell type alert text "The internet line does not work"
    fw# set action redial type reconnect interface dsl
    fw# set monitor internet-ok type ping target 9.9.9.9 interface dsl interval 10 failures 3 on-down tell on-down redial
    fw# set route 10.20.0.0/16 gateway 192.168.1.2 monitor internet-ok backup-gateway 192.168.1.3
    fw# commit
    fw# exit
    fw> show monitors
    ```

Types are `ping`, `tcp`, `http`, `dns` and `ups`. An action sends an alert, calls a web address,
reconnects a line, or adds an address to or removes it from a dynamic object, which policies can use.
Several internet lines are better served by [SD-WAN](sd-wan.md).

## Schedules

=== "Web interface"

    **Diagnosis › Schedules**: **Add schedule**.

    ![A schedule](images/gui/monitoring/schedules+nightly.png)

=== "Command line"

    ```
    fw# set schedule nightly time 04:30 action redial
    ```

`every-minutes` runs again and again instead, and `day` limits the days. Times are in the
time zone of the firewall, which is UTC until you set another one on the page System or with `set system
time-zone Europe/Brussels`.

## Look closer

- `test policy from 192.168.1.10 to 1.1.1.1 protocol tcp port 443` says which policy decides, without
  sending anything. The page Troubleshoot does the same.
- `capture eth1 address 192.168.1.10 port 443 seconds 20` shows packets. In the web interface, the
  recording downloads as a file for Wireshark. While it runs on a VLAN, bridge, bond or PPPoE
  interface, traffic does not take the fast path.
