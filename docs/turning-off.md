# Turning things off without deleting them

<!-- pictures: set interface guest type vlan parent eth1 vlan-id 30 mode static address 192.168.30.1/24; set zone guests interface guest; set route 10.20.0.0/16 gateway 192.168.1.2 -->

Nearly everything in a list can be turned off and keeps its settings: interfaces, policies, routes, DHCP servers,
DNS names, VPN devices, SD-WAN lines, containers and more. What is off has no effect, as if it was not there.

=== "Web interface"

    Each row has a switch in front of its name. Like any change, it goes into the draft and works after you
    commit. **Turn off without deleting** in the dialog of an entry does the same.

    ![The interface guest is turned off](images/gui/turning-off/interfaces.png)

=== "Command line"

    ```
    fw# set interface guest disabled true
    fw# set route 10.20.0.0/16 disabled true
    fw# commit
    ```

    `delete interface guest disabled` turns it on again.

## What happens

- An **interface** that is off goes down and loses its addresses and routes. A switch or computer at a port sees
  that the link is gone. VLANs and PPPoE connections on it are off too, and come back with it. A tunnel ends.
  Its zone, policies and DHCP server stay in the configuration.
- A **policy** that is off is skipped. The next one that fits decides.
- A **route** that is off is removed. The traffic takes the next best route, which can be the internet.

The firewall refuses to turn something off while something else cannot do without it, and says what that is.
It also checks what is off. So you can always turn it on again without a surprise, with one exception: an
interface that is off may have the same network as another one, such as a replacement. Only one of the two can be
on.

!!! warning
    If you turn off the interface you are connected through, you lose the connection. The firewall then goes
    back by itself, because you cannot confirm the commit.

Address objects, services, zones and tags have no switch. In many places an empty list means "everything", so
turning off an object could open a policy wider than you want. Turn off the policy instead.

## By time, or when something fails

An [action](monitoring.md#monitors) can turn something on or off. [Schedules](monitoring.md#schedules),
[monitors](monitoring.md#monitors) and the [watchdog](watchdog.md) run actions. This turns off the guest network at
night:

=== "Web interface"

    1. **Alerts and automation › Actions**: add one action that turns the interface off and one that turns it on.
    2. **Alerts and automation › Schedules**: add a schedule for each.

    ![An action that turns an interface off](images/gui/turning-off/actions+guests-off.png)

    ![A schedule for the night](images/gui/turning-off/schedules+night.png)

=== "Command line"

    ```
    fw# set action guests-off type turn-off kind interface item guest
    fw# set action guests-on type turn-on kind interface item guest
    fw# set schedule night time 23:00 action guests-off
    fw# set schedule morning time 07:00 action guests-on
    fw# commit
    ```

- The list shows what was turned on or off by an action, and by which schedule, monitor or rule. `show switched`
  tells the same.
- An action changes the saved configuration, so it also holds after a restart. Each time is a version of its own in the
  history, which you can go back from.
- A draft you are working on keeps its other changes. It gets the same switch, so your commit does not turn it back.
- While a commit waits for your confirmation, the action waits too.
- You can always use the switch yourself. The next action switches it again.
- If an action cannot do it, such as when something else needs the entry, nothing changes and you get a
  [notification](notifications.md) of the kind `fault`.
- What comes from a [central server](central-management.md) can only be turned off there.

To turn something off on a switch, access point or router next to the firewall, see
[network integrations](switches.md#turn-interfaces-on-and-off-and-reboot-devices).

!!! note
    To allow or block traffic at set times, a [time range](time-ranges.md) in the policy is simpler. It needs no
    actions and makes no versions.
