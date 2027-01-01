# Bandwidth and priority

<!-- pictures: set interface eth0 mode static address 198.51.100.10/24; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set address nas value 192.168.1.20; set address backup-server value 203.0.113.80; set zone guest interface eth2; set time-range school-hours period week day monday day tuesday day wednesday day thursday day friday start 08:00 end 15:00 -->

Quality of service (QoS) has two parts. **Traffic shaping** keeps an internet connection
from filling up. **Bandwidths** say how fast some traffic may be and what goes first. A
bandwidth is an object that any number of policies can use, so everything a policy can look
at can have one: addresses, zones, devices, users, services, apps, priority marks and times.

## Limit a download program by its mark

Many programs write a priority mark (DSCP) into their packets. This example limits what a
download program on the NAS marks with `cs1`, and lets everything else go first:

=== "Web interface"

    1. **Policies and objects › Traffic shaping**: **Add connection**, choose the internet connection and enter both speeds.
    2. On the same page, part **Bandwidths**: **Add bandwidth**.
    3. **Policies and objects › Policies**: **Add policy** with the action **Log or adjust only**.
    4. Below **Add**, choose **Bandwidth and priority** and **Only with a priority mark**.
    5. **Save to draft** puts it above the policies that allow or deny. Then **Review and commit**.

    ![A bandwidth for downloads](images/gui/bandwidth/shaping+downloads.png)

    ![A policy for marked traffic](images/gui/bandwidth/policies+marked-downloads.png)

    ![The list of bandwidths](images/gui/bandwidth/shaping~bandwidths.png)

=== "Command line"

    ```
    fw# set shaping eth0 download-mbit 900 upload-mbit 450
    fw# set bandwidth downloads download-mbit 400 upload-mbit 50 priority low
    fw# set policy marked-downloads from inside to outside action continue source nas dscp cs1 bandwidth downloads
    ```

A policy with the action `continue` decides nothing. It gives the traffic its bandwidth, and
a policy below still allows or denies it. A policy that allows traffic can name a bandwidth
too. The first matching policy with a bandwidth counts.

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

## How it works

- **Download** is towards the side that opened the connection, **upload** is from it.
- **Together or each**: usually all connections of all policies with a bandwidth share its speed.
  With `share each`, every address that opens connections has it for itself. A device often has several
  addresses with IPv6, and each counts.
- **Priority** counts while a shaped connection is full, in both directions: `low` for downloads,
  `high` for video, `highest` for calls. Without one, the marks in the packets decide. It needs
  traffic shaping on the internet connection.
- **Marks** are read from the first packet of a connection. To write marks, use a [tag](tags.md) with `dscp`.
- **Limits drop** what is too fast, which makes programs slow down. Some dropped packets are normal.
  Nothing reserves a minimum speed.
- **Fast path**: connections with a bandwidth do not use it, so they need more processor power.
- [Speed limits per device](mobile-power.md) also hold. The lowest limit counts.
- **Not possible**: traffic to the firewall itself, and services that the firewall passes on to a
  server pool, or opens with [SSL inspection](decryption.md) for your own servers. When an app is only recognised after SSL inspection, its connection has no bandwidth.
- There can be 30 bandwidths.

`show bandwidths` tells how much went through and was dropped. `show connections` names the bandwidth of a
connection, and `test policy` the one that a new connection would get.
