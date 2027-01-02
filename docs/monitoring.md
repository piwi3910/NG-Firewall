# Monitoring

<!-- pictures: set interface eth0 mode none; delete interface eth0 request-prefix; set interface dsl type pppoe parent eth0 username name@provider password secret request-prefix 56; delete zone outside interface eth0; set zone outside interface dsl; set interface eth1 prefix-from dsl -->

## What happens now

| Command | Page | Shows |
| --- | --- | --- |
| `show status` | Dashboard Status | Health, load, memory, problems |
| `show hardware` | System › Hardware | Temperatures, fans, drives, memory and network cards. See [Hardware](hardware.md) |
| `show interfaces` | Dashboard Network | Links, addresses and traffic |
| `show report apps week` | Traffic and logs › Reports | [Websites, apps, devices and more](reports.md) on record |
| `show usage day` | Dashboard Status | Devices, apps and destinations with the most traffic |
| `show devices` | Traffic and logs › Network map | [Devices](devices.md) on your networks and where their traffic goes |
| `show traffic` | Traffic and logs › Live traffic | Who uses the line now |
| `show flows` | Traffic and logs › Live traffic | Who uses which app now, where it goes and how fast |
| `show connections` | Traffic and logs › Live traffic, **Sessions** | What is open, the largest first, with [filters](#filter-and-sort) |
| `show log follow` | Traffic and logs › Log | Decisions of policies, attacks, threats |
| `show log service` | Traffic and logs › Log, All services | [What DHCP, VPN and every other service did](#what-the-services-did) |
| `show alerts` | Alerts and automation › Notifications, and the card **Alerts** of a dashboard | Recent events |
| `show incidents` | Alerts and automation › Incidents | [What goes wrong, with its probable cause](incidents.md) |
| `show time` | System › Time | Whether the clock is right, and who asks for it |
| `show audit` | Traffic and logs › Audit log | [Who signed in and changed what](#who-changed-what) |

[The dashboards](dashboards.md) have graphs of the last hour, day, week or month: traffic of each
interface, decisions in the log, processor, memory, connections and temperature. Click a device, an
app, a destination or a bar to see it in the log. The dashboard **Network** lists the interfaces with
a link. **Not connected** and **All** show the others, and a line below the list names those that are
in a zone but have no link.

![The dashboard Status](images/gui/monitoring/overview.png)

## Live traffic

=== "Web interface"

    **Traffic and logs › Live traffic** shows which devices use which applications now, and the country or zone
    that goes to. A band is as wide as its speed, both ways together. Click a band or a name to filter by it, and again
    to remove the filter. The list below has the same traffic with its policy and its speed each way. **Pause** holds
    the picture still, and **Log** at the end of a row shows what the log says about it.

    ![Live traffic](images/gui/monitoring/live.png)

    Choose **Sessions** for the session table, which also has connections that carry nothing now. The columns for the
    tag and the bandwidth are there when a session has one. Sessions between the firewall's own services are left out.
    Choose **Show loopback and local sessions** in the menu at the top right to see them too.

    **Clear all sessions** in the same menu makes everything pass the policies again, such as after a commit that
    forbids something. Calls and downloads stop then.

=== "Command line"

    ```
    fw> show traffic
    fw> show flows app:netflix
    fw> show connections device:tablet
    fw> clear connections
    ```

The firewall itself keeps what the graphs show, for 31 days and never more than a few megabytes: the
longer ago, the coarser. Who uses the line is read from the open connections twice a minute, so very
short ones are missing. An app that is not known shows as its protocol and port, such as `tcp 443`.

## Search the log

=== "Web interface"

    **Traffic and logs › Log** follows what happens now. Choose what to show in the menu at the left and a time, then add filters with the buttons
    above the log or in the heading of a column. Right-click a value to see only it, or all but it.
    Click a bar for its time, and an entry for its details and its policy. **All traffic** also has what no policy logs,
    and from there you can [block it at once](reports.md#block-something-you-see).

    ![The log](images/gui/monitoring/log.png)

=== "Command line"

    ```
    fw> show log action:blocked source:192.168.1.0/24
    fw> show log follow policy:guest-web -port:53
    ```

[Filter and sort](#filter-and-sort) tells how to put filters together. The fields of the log are:

| Word | Finds |
| --- | --- |
| `policy:guest-web`, `policy:none` | Decisions of a policy, or where none matched |
| `keyword:printer` | The [keyword](policies.md#only-log-to-find-something) of a policy or a standard |
| `action:blocked` | Everything stopped. Also `allow`, `deny`, `reject`, `block` and `alert` |
| `source:192.168.1.0/24`, `destination:…`, `address:…` | An address or a network, `address` on either side |
| `device:tablet`, `user:ann`, `site:example.com`, `country:NL`, `from:guest`, `to:outside` | Who, and to where. Needs [reporting](reports.md) |
| `port:443`, `protocol:udp`, `app:youtube` | What the traffic was |
| `in:eth1`, `out:eth0`, `interface:eth0` | Where it came in or left |
| `signature:…`, `severity:critical`, `category:…`, `list:…` | Attacks and threats |
| `part:dhcp`, `level:error` | What a service did, and how serious it is |
| `kind:malware`, `url:http://example.com/*` | Files with malware, and where they came from |

Only some kinds of entries, or what they have in common:

```
fw> show log policy
fw> show log system
fw> show log summary action:blocked
```

### What the services did

=== "Web interface"

    1. Open **Log** and the menu at the left, which says **Logging settings** at first.
    2. Choose a service, such as **DHCP**, **VPN** or **Reverse proxy**, or type a part of its name. The
       number behind it tells how many entries there are. **All services** has them all.
    3. Filter by **Level** to see only warnings and errors.

    ![What the services did, with the menu to choose one](images/gui/monitoring/_services.png)

=== "Command line"

    ```
    fw> show log service part:dhcp
    fw> show log service follow part:vpn,wifi
    fw> show log service level:error,warning
    ```

The entries are what each service writes itself: which device got an address, who connected to the VPN, which
neighbour of a routing protocol came or went. What the firewall did is between them, such as a new configuration
or an interface without a link. Only administrators see **Authentication and audit**.

- The latest 10,000 entries are kept in memory, and read again from the system journal after a restart. One
  service can add 300 in a minute. Passwords and keys from the configuration are replaced.
- Names that devices ask for are on **DNS activity**, and requests to AI models on **AI usage**.
- Kubernetes itself only shows its errors. What a container writes is not here.
- These messages do not go to [log servers](telemetry.md). Important events do.
- A [notification rule](notifications.md) gets them when its search has `part:`, such as `part:vpn connected`.

### From settings to their log and back

Every page whose feature writes to the log has a switch **Settings | Log** at the top right, such as **DHCP**,
**VPN** and all under **Protection**. **Log** shows only what that page did, such as the attacks that intrusion prevention
found. The first half of the switch then leads back to the settings. Filters that you add in the log are
still there when you come back to it. For **DNS filtering**, the log is the page **DNS activity**.

Choose the time **Since the last commit** to see only what your newest change does.

![Attacks in the log, with the way back to the settings](images/gui/monitoring/_ips-log.png)

On the command line, `show log ips` or a search such as `show log part:quarantine` finds the same.

| Page | Search |
| --- | --- |
| Intrusion prevention, Malware scanning, Threat blocking, Web firewall | `kind:ips`, `kind:malware`, `kind:threat`, `kind:web` |
| SSL inspection, Apps, Web filters, File types | `-decryption:none`, `-app:none`, `-webfilter:none`, `-filetype:none` |
| Quarantine, Automatic blocklist | `part:quarantine`, `part:blocks` |
| Behaviour analytics, Honeypot | `part:behaviour`, `part:decoy` |
| Any other service | `show log service part:dhcp`, with its name after `part:` |

The search looks at the latest 20,000 entries or more. To keep all of them,
[send them to a log server](telemetry.md).

## Filter and sort

The log, [reports](reports.md), live traffic and the audit record all filter in the same way.

=== "Web interface"

    Each filter button, and the funnel in the heading of a column, lists the values that are there with
    how often. Choose one or more, or type another. **Is not** leaves them out. The chosen filters show
    below the buttons: click one to change it, and **+ or** to begin another group. An entry has to fit
    all filters of one group. The same search stands in the field above, where you can also type it.

    Click the heading of a column to sort by it, and again to turn the order around. Smaller lists, such
    as quarantine, sort in the same way.

    ![Two groups of filters in the log](images/gui/monitoring/_filters.png)

=== "Command line"

    ```
    fw> show log (device:tablet or user:ann) not port:53,853
    fw> show connections received:>100MB not protocol:udp sort:-received
    fw> show report websites week device:tablet sort:-count
    fw> show audit 100 user:ann result:refused
    ```

| You write | It finds |
| --- | --- |
| `tablet youtube` or `tablet and youtube` | What has both words, in any place |
| `device:tablet or user:ann` | What fits one side |
| `not port:53` or `-port:53` | What does not fit |
| `(device:tablet or device:phone) port:443` | Brackets hold together what belongs together |
| `port:80,443` | One of several values |
| `app:goo*` | What begins like this |
| `received:>10MB`, `port:<1024` | More or less than a number |
| `user:none` | What has no value there |
| `"link is down"`, `device:"my tablet"` | Words that belong together |

Without brackets, `and` goes before `or`. On the command line, `sort:app` sorts by a field and
`sort:-app` the other way around.

The flows of Live traffic have the fields `device`, `user`, `app`, `destination`, `country`, `address`,
`port`, `protocol`, `policy`, `from` and `to` (zones), `receive`, `send` and `speed`, as in `receive:>10M`.
Its sessions have `device`, `source`, `destination`, `address`, `port`, `protocol`, `state`,
`sent`, `received`, `traffic`, `tag` and `bandwidth`. The audit record has `user`, `from`, `action`,
`detail`, `token` and `result` (`done` or `refused`).

Sorting covers all that matches, not only what is on the screen. A sorted log is read again
every five seconds while you follow it.

## Who changed what

=== "Web interface"

    **Traffic and logs › Audit log** lists every sign-in, commit and other action of a person or a program, with the
    address it came from. Only administrators see it.

    ![The audit record](images/gui/monitoring/audit.png)

=== "Command line"

    ```
    fw> show audit
    fw> show audit 100 user:ann
    ```

To send logs, flows and measurements elsewhere, see [Telemetry](telemetry.md).

To get a message when something happens, see [Notifications](notifications.md).

## Monitors

A monitor tests something again and again. It can switch routes and run actions:

=== "Web interface"

    1. **Alerts and automation › Actions**: **Add action** for what shall happen.
    2. **Alerts and automation › Monitors**: **Add monitor** with its actions.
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
reconnects a line, adds an address to or removes it from a dynamic object, which policies can use, or
[turns something on or off](turning-off.md#by-time-or-when-something-fails), such as a backup policy.
It can also [turn an interface of a linked device on or off, or reboot that device](switches.md#when-something-fails-or-by-time).
To repair something when it stops working, with limits, use the [watchdog](watchdog.md). Several
internet lines are better served by [SD-WAN](sd-wan.md).

`on-up` runs actions when the monitor works again, as `on-down` does when it fails.

## Schedules

=== "Web interface"

    **Alerts and automation › Schedules**: **Add schedule**.

    ![A schedule](images/gui/monitoring/schedules+nightly.png)

=== "Command line"

    ```
    fw# set schedule nightly time 04:30 action redial
    ```

`every-minutes` runs again and again instead, and `day` limits the days. For anything else, such as every third
Friday or the first day of each month, choose a [time range](time-ranges.md) with `during`. Times are in the
time zone of the firewall, which is UTC until you set another one on the page System or with `set system
time-zone Europe/Brussels`.

## Look closer

Ask which policy decides about a connection, without sending anything, or record the packets of an interface:

=== "Web interface"

    **Traffic and logs › Diagnostics**:

    - **Policy lookup** Enter the addresses, the protocol and the port, and click **Check**. It names the policy
      and each step on the way there. It can also try the draft before you commit.
    - **Packet capture**: choose the interface and **Start capture**. The packets show on the page, or download as a
      **PCAP file**. Only administrators can do this.

    ![Which policy decides](images/gui/monitoring/troubleshoot~policy-lookup.png)

    ![Record packets](images/gui/monitoring/troubleshoot~packet-capture.png)

=== "Command line"

    ```
    fw> test policy from 192.168.1.10 to 1.1.1.1 protocol tcp port 443
    fw> capture eth1 address 192.168.1.10 port 443 seconds 20
    ```

While a recording runs on a VLAN, bridge, bond or PPPoE interface, traffic does not take the fast path.

## Measurements over time

The graphs of the [dashboards](dashboards.md) in numbers, with the lowest, average and highest value:

```
fw> show measurements
fw> show measurements week
fw> show hardware history day
```
