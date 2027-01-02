# Watchdog

<!-- pictures: set interface dsl type pppoe parent eth0 mode none username name@provider password secret; set interface br0 type bridge mode static address 192.168.70.1/24; set container home-assistant image ghcr.io/home-assistant/home-assistant:stable interface br0 address 192.168.70.10 -->

The watchdog repairs by itself what stopped working. You write rules: what has to work, and what to
do when it does not.

- When an address does not answer, take an interface down and up.
- When a container stops answering, restart it.
- When nothing else helps, restart the firewall.

It also restarts the firewall when that hangs.

## Rules

=== "Web interface"

    **Alerts and automation › Watchdog**: **Add watchdog rule**. On the left is what has to work, on the right
    what happens otherwise.

    ![A rule for an internet line](images/gui/watchdog/watchdog+line.png)

=== "Command line"

    ```
    fw# set watchdog rule line check ping target 9.9.9.9 interface dsl
    fw# set watchdog rule line action restart-interface restart-interface dsl
    fw# commit
    ```

| `check` | Fails when |
| --- | --- |
| `ping`, `tcp`, `http`, `dns` | The `target` does not answer, as with a [monitor](monitoring.md#monitors) |
| `monitor` | One of your [monitors](monitoring.md#monitors) is down |
| `container` | A [container](containers.md) does not run, or does not answer on its `port` |
| `module` | A [module](modules.md), such as intrusion prevention, does not run. `platform` is Kubernetes itself |

| `action` | Does |
| --- | --- |
| `restart-interface` | Takes the interface down for three seconds and up again. PPPoE, a modem, Tailscale, ZeroTier, Cloudflare Tunnel, Pangolin, ngrok and IPsec connect again instead |
| `restart-container` | Ends the container. Kubernetes starts it again with its data |
| `restart-module` | The same for a module. Kubernetes itself restarts while the containers go on |
| `restart-firewall` | Restarts the whole firewall |
| `run-actions` | Runs [actions](monitoring.md#monitors), such as calling a web address that switches a power socket, or [turning on a backup](#turn-on-a-backup) |

VLANs on an interface are interrupted with it. If you restart the interface you are connected
through, you lose the connection for some seconds too.

## A container that hangs

A program that hangs often still runs, and Linux still accepts connections for it. So give the rule a
port and a page. The watchdog asks for the page, with or without encryption, and any answer below 500
is good, also one that asks to sign in.

=== "Web interface"

    ![A rule for a container](images/gui/watchdog/watchdog+home-assistant.png)

=== "Command line"

    ```
    fw# set watchdog rule home-assistant check container container home-assistant port 8123 path /
    fw# set watchdog rule home-assistant action restart-container wait 120
    ```

## Turn on a backup

Instead of a repair, a rule can turn something on, and off again once all is well. `run` has the actions for
when it fails, and `afterwards` those for when it works again. This turns on a policy for a
second line while the first one is down:

=== "Web interface"

    ![A rule that turns on a backup](images/gui/watchdog/watchdog+first-line.png)

=== "Command line"

    ```
    fw# set policy over-second-line from inside to outside action allow disabled true
    fw# set action backup-on type turn-on kind policy item over-second-line
    fw# set action backup-off type turn-off kind policy item over-second-line
    fw# set watchdog rule first-line check ping target 9.9.9.9 interface dsl
    fw# set watchdog rule first-line action run-actions run backup-on afterwards backup-off
    ```

An action can also turn on an interface of a linked device, such as the modem of a 5G router, or
[reboot the device](switches.md#enable-and-disable-interfaces-and-reboot-devices).

[Turning things off](turning-off.md) explains what such an action changes. `afterwards` works for the other
repairs too, and only runs when the rule had something to repair.

## It does not go on forever

A target can be away for good, and a restart then only does harm. So each rule has limits:

- Something is done after three failed tests in a row (`failures`), 10 seconds apart (`interval`).
- A repair gets 60 seconds to help (`wait`). This time doubles with each attempt.
- After three `attempts`, the rule gives up until it works again. With `at-last restart-firewall` it
  restarts the firewall first.
- The attempts start from zero once it has worked for ten minutes.
- Rules restart the firewall at most twice within 24 hours, all together (`restarts-per-day`). They never do
  so in its first ten minutes, during an update, or while a commit waits for your confirmation.

- With `during`, it repairs only in some [time ranges](time-ranges.md), such as a maintenance window. At other
  times it still looks and shows what is wrong, and repairs when the next range begins. Attempts are counted
  over all ranges together.

    ```
    fw# set time-range maintenance period night start 02:00 end 04:00
    fw# set watchdog rule home-assistant during maintenance
    ```

!!! warning
    Do not restart the firewall because one address on the internet does not answer. When your
    provider has an outage, a restart does not help, and your networks inside go down as well.

## When the firewall hangs

=== "Web interface"

    **Alerts and automation › Watchdog**: turn on **Hardware watchdog timer**.

    ![The watchdog](images/gui/watchdog/watchdog.png)

=== "Command line"

    ```
    fw# set watchdog restart-on-hang true hang-seconds 60
    ```

Most machines have a watchdog in their hardware: a clock that restarts the machine unless Linux
winds it up again and again. The firewall does so as long as its disk takes data, and programs and
services start. If one of them stops answering for `hang-seconds`, or Linux itself does, the machine
restarts.

Without such hardware, Linux has one in software. It helps when the disk or services hang, but not
when Linux itself stops. The page says which one you have.

After three starts like this within an hour it pauses for an hour, so that you can sign in and look. A
power cut counts as one, because the firewall cannot tell the difference.

## See what it did

```
fw> show watchdog
```

The page shows the same. Each repair is in the log, and [notifications](notifications.md) of the kind
`watchdog` tell you about it.

## Limits

- In a [cluster](cluster.md), the member that has the interface or the container follows a rule. Both
  members notice a hang by themselves.
- Rules are for one firewall. A [central server](central-management.md) does not share them.
- A watchdog cannot help before Linux has started.
