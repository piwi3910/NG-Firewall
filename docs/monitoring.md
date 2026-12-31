# Monitoring and alerts

## What happens now

| Command | Page | Shows |
| --- | --- | --- |
| `show status` | Overview | Health, load, memory, problems |
| `show interfaces` | Overview | Links, addresses and traffic |
| `show traffic` | Live traffic | Who uses the line |
| `show connections` | Live traffic | What is open, the largest first |
| `show log follow` | Log | Decisions of policies, attacks, threats |
| `show alerts` | Alerts | Recent events |
| `show audit` | Audit record | Who signed in and changed what |

To send logs, flows and measurements elsewhere, see [Telemetry](telemetry.md).

## Alerts

By mail or as a JSON message to a web address:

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
