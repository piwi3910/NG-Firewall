# Behaviour analytics

A camera that is taken over still looks like a camera. What changes is what it
does: it talks to a country where it never was, sends far more than before, or
tries all other devices. The firewall learns what each device usually does, and
raises an alert when it does something else. It blocks nothing by itself.

It is on for a new firewall. After an update from an older version, turn it on:

=== "Web interface"

    1. **Protection › Behaviour analytics**: choose **On**. It learns from the [reports](reports.md), so they must be on too.
    2. Under **Settings**, choose what to look for, and add devices that search the network for you to **Exceptions**.

    ![The page Behaviour analytics](images/gui/unusual-behaviour/behaviour.png)

=== "Command line"

    ```
    fw# set reporting enabled
    fw# set address my-scanner value 192.168.1.10
    fw# set behaviour enabled exception my-scanner
    fw# commit
    fw> show behaviour
    fw> show behaviour devices
    ```

## What it notices

| Check | Raises an alert when |
| --- | --- |
| `country` | A device that stays in few countries connects to a new one. Computers and phones reach new countries all the time, so for a device that does, only when it sends more than 20 MB there within a day |
| `volume` | A device sends more than five times its largest hour or day so far to the internet, and at least 200 MB in the hour or 1 GB in the day |
| `scan` | Within ten minutes, a device tries at least 20 addresses or 30 ports of one device, and three times as many as it ever did |

- A scan counts for devices on other networks, for those on its own network, and for the ports that
  malware uses to spread over the internet, such as telnet and remote desktop.
- A device is known after it was in use on 7 days. `learn-days` changes that. If the
  firewall has reports of the last weeks, it learns from them at once.
- Before that, only a scan of 60 addresses or 100 ports raises an alert.
- Time servers and name servers do not count as a new country.

## When you get an alert

The [notification](notifications.md) is of the kind `behaviour`. The page lists what happened in the last 30
days. For each entry:

- **Mark as normal** makes it usual for this device, so it raises no alert again:

    ```
    fw> behaviour normal country-br-02:00:00:00:00:61
    ```

- **Quarantine** cuts the device off, if [quarantine](quarantine.md) is on.

What is unusual does not become normal by itself. While it goes on, there is at most one more alert a day, and
none for the same country.

Use **Reset** for a device that got another task, or `behaviour relearn` with its address in the list.

## Cut a device off by itself

Watch the alerts for some weeks first. Then choose what [quarantine](quarantine.md) should react to. `scan` is the
clearest sign, a new country the weakest:

=== "Web interface"

    **Protection › Quarantine**, part **Rules**: press **Add quarantine rule**, choose **scan** under **Triggers** and **Isolate** as **Action**.

    ![Quarantine after a scan](images/gui/unusual-behaviour/quarantine+scans.png)

=== "Command line"

    ```
    fw# set quarantine enabled
    fw# set quarantine rule scans trigger scan action isolate
    fw# commit
    ```

## Limits

- Slow scans that stay below the numbers, and data that leaves in small parts over weeks, are not noticed.
- Countries come from lists of addresses, which are sometimes wrong. A cloud service can also move to another
  country, which looks the same as a new one.
- A backup to the cloud or a holiday's worth of photos can be far more than usual. Call it normal once.
- Of the traffic inside one network, the firewall only sees who asks for an address (ARP). So it notices a scan over
  IPv4 there, and nothing over IPv6. A [decoy](decoy.md) helps as well.
- A phone that changes its hardware address is a new device each time. Most phones keep one for each
  Wi-Fi network.
- What it learns stays on the firewall: for each device its countries and the largest amounts of the last 35 days. A device
  that is away for 60 days is forgotten. The members of a [cluster](cluster.md) share it.
