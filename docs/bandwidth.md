# Bandwidth and priority

<!-- pictures: set interface eth0 mode static address 198.51.100.10/24; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set address nas value 192.168.1.20; set address backup-server value 203.0.113.80; set zone guest interface eth2; set device tablet mac 02:00:00:00:00:0a; set address tablet type device device tablet; set time-range school-hours period week day monday day tuesday day wednesday day thursday day friday start 08:00 end 15:00 -->

Quality of service (QoS) works like the rest of the firewall: a **bandwidth** is an object that
says how fast traffic may be and what goes first, and **policies** say which traffic gets it. So
everything a policy can look at can have one: addresses, zones, devices, users, services, apps,
priority marks and times. A bandwidth that no policy uses does nothing.

Only [bufferbloat control (SQM)](#bufferbloat-control-sqm) belongs to a WAN interface and not to a policy. It is on
the same page, **Policies and objects › Traffic shaping**, and priorities need it.

## Limit a download program by its mark

Many programs write a priority mark (DSCP) into their packets. This example limits what a
download program on the NAS marks with `cs1`, and lets everything else go first:

=== "Web interface"

    1. **Policies and objects › Traffic shaping**, part **Bufferbloat control (SQM)**: **Add SQM interface** and enter both rates.
    2. On the same page: **Add traffic shaper**.
    3. **Policies and objects › Policies**: **Add policy** with the action **Continue**.
    4. Below **Add**, choose **Traffic shaping** and **Match DSCP**.
    5. **Save to draft** puts it above the policies that allow or deny. Then **Review and commit**.

    ![A bandwidth for downloads](images/gui/bandwidth/shaping+downloads.png)

    ![A policy for marked traffic](images/gui/bandwidth/policies+marked-downloads.png)

    ![The list of bandwidths](images/gui/bandwidth/shaping.png)

=== "Command line"

    ```
    fw# set shaping eth0 download-mbit 900 upload-mbit 450
    fw# set bandwidth downloads download-mbit 400 upload-mbit 50 priority low
    fw# set policy marked-downloads from inside to outside action continue source nas dscp cs1 bandwidth downloads
    ```

A policy with the action `continue` decides nothing. It gives the traffic its bandwidth, and
a policy below still allows or denies it. A policy that allows traffic can name a bandwidth
too. The first matching policy with a bandwidth counts.

Put it above the policy that allows the traffic, or it is never reached. The web interface does that
by itself. On the command line a new policy comes last, so move it, such as with
`move policy marked-downloads before inside-to-internet`.

## Bufferbloat control (SQM)

When a line is full, packets wait in the modem or at the provider, often for hundreds of milliseconds. That is
bufferbloat, and calls and games suffer from it. Smart queue management (SQM) shapes the WAN interface slightly below the
speed of the line, so that the queue is in the firewall, which keeps it short.

=== "Web interface"

    1. **Traffic and logs › Speedtest**: **Test now** measures the line. **Apply 95% of measured speed** then puts the
       result in the draft.
    2. To enter the rates yourself: **Policies and objects › Traffic shaping**, part **Bufferbloat control (SQM)**,
       **Add SQM interface**.

    ![SQM on a WAN interface](images/gui/bandwidth/shaping+eth0.png)

    The same settings are in the dialog of the interface, **Network › Interfaces**.

    ![SQM in the dialog of the interface](images/gui/bandwidth/interfaces=eth0.png)

=== "Command line"

    ```
    fw# set shaping eth0 download-mbit 900 upload-mbit 450
    ```

- **Rates**: 90 to 95 percent of what the speed test measures without SQM. Higher ones have no effect, lower ones waste
  bandwidth. Test again afterwards: the latency under load should stay close to the idle latency.
- **Queue**: CAKE in both directions. It separates flows like fq_codel, shares the line between the hosts behind NAT, and has
  four classes of priority by DSCP (diffserv4).
- **Interface**: the one with the address of the internet connection. With PPPoE, that is the PPPoE interface.
- **Overhead**: `overhead` is what the line adds to each packet in bytes. The default of 44 is safe for all common lines.
- **Fast path**: all traffic of the physical port goes through the processor, also that of other VLANs on it. A line of
  1 Gbit/s or more needs one that can keep up.

## More examples

=== "Web interface"

    Choose the bandwidth in the policy for these addresses, zones, apps or times. For everything
    between two zones, choose it in the standard of that pair of zones on the page **Policies**.

    ![A bandwidth for video at school hours](images/gui/bandwidth/policies+video-at-school.png)

=== "Command line"

    ```
    fw# set bandwidth copies upload-mbit 100
    fw# set bandwidth video download-mbit 10 share each
    fw# set bandwidth guests download-mbit 50 upload-mbit 10
    fw# set policy backup from inside to outside action continue source nas destination backup-server bandwidth copies
    fw# set policy video-at-school from inside to outside action continue app netflix during school-hours bandwidth video
    fw# set standard guests from guest to outside bandwidth guests
    ```

- **From one address to another**: `backup` names a source and a destination.
- **Apps and times**: `video-at-school` counts only in the time range. When it starts or ends, open
  connections follow within seconds and are not cut.
- **Zones**: a standard holds for every allowing policy between two zones without a bandwidth of
  its own.

## Limit each device

This replaces the speed limits per device of earlier versions. The tablet gets 20 Mbit/s, and
each guest 50 Mbit/s:

=== "Web interface"

    1. **Policies and objects › Address objects**: **Add address object** of the type **Device**, and choose the tablet.
    2. **Policies and objects › Traffic shaping**: add a bandwidth. For one that many devices use, choose **Per source IP**.
    3. **Policies and objects › Policies**: add a policy with the action **Continue** for what the tablet opens.
    4. Add a second one for what others open to the tablet, with **Apply limit to** set to **Destination**.

    ![What others open to the tablet](images/gui/bandwidth/policies+to-tablet.png)

=== "Command line"

    ```
    fw# set bandwidth tablet download-mbit 20 upload-mbit 5
    fw# set policy tablet to outside action continue source tablet bandwidth tablet
    fw# set policy to-tablet from outside to inside action continue destination tablet bandwidth tablet bandwidth-for receiver
    fw# set bandwidth each-guest download-mbit 50 share each
    fw# set policy each-guest from guest to outside action continue bandwidth each-guest
    ```

Both policies of the tablet share the same 20 Mbit/s. Without something that is open from
outside, the first one is enough.

**After an update**, each speed limit of before is a bandwidth with two such policies at the top of
the list. There is one difference: a connection has one bandwidth only. Before, a limit and the
bandwidth of a policy both counted, and now the first policy does.

## How it works

- **Download** is towards the side that opened the connection, **upload** is from it. With
  `bandwidth-for receiver` it is the other way round.
- **Together or each**: usually all connections of all policies with a bandwidth share its speed.
  With `share each`, every address has it for itself. A device often has several
  addresses with IPv6, and each counts. To add them up, give the device a bandwidth of its own.
- **Priority** counts while a shaped connection is full, in both directions: `low` for downloads,
  `high` for video, `highest` for calls. Without one, the marks in the packets decide. It needs
  [bufferbloat control](#bufferbloat-control-sqm) on the WAN interface.
- **SD-WAN**: a [steering rule](sd-wan.md#steer-by-tag-and-traffic-shaper) chooses the lines for a bandwidth, and its priority
  also counts [inside tunnels between sites](sd-wan.md#qos-in-tunnels).
- **DSCP values** are read from the first packet of a connection. To write marks, use a [tag](tags.md) with `dscp`.
- **Limits drop** what is too fast, which makes programs slow down. Some dropped packets are normal.
  Nothing reserves a minimum speed.
- **Fast path**: connections with a bandwidth do not use it, so they need more processor power.
- **Not possible**: traffic to the firewall itself, and services that the firewall passes on to a
  load balancer, or opens with [SSL inspection](decryption.md) for your own servers. When an app is only recognised after SSL inspection, its connection has no bandwidth.
- There can be 30 bandwidths. One for both senders and receivers counts twice.

`show bandwidths` tells how much went through and was dropped. `show connections` names the bandwidth of a
connection, and `test policy` the one that a new connection would get.

## Policies that remember the sender

`add-source-to` of a policy puts the sender of its traffic in a dynamic address object, which other policies can limit or
block. `add-source-minutes` is how long it stays there after its last connection, 60 minutes unless set.
