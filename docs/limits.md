# Floods and port scans

A policy can limit each sender: how many connections it opens in a minute, how many it has open, and how
many different addresses and ports it tries. This stops port scans, password guessing at your own servers
and simple floods, from the internet and from devices inside.

## Block port scans from the internet

A scan tries ports that no policy allows. So use a policy that decides nothing itself, stands first, and
only watches:

=== "Web interface"

    1. **Policies and objects › Policies**: **Add policy** from the zone of the internet, with any zone as **To zone** and the action **Log or adjust only**.
    2. Turn **Log new connections** off, unless you want an entry for each.
    3. Under **Add**, choose **Limit each sender**. Enter the number of different targets, and choose **Block the sender for a while**.
    4. Drag it to the top of its group.

    ![A policy against port scans](images/gui/limits/policies+no-scans.png)

=== "Command line"

    ```
    fw# set policy no-scans from outside action continue guard scans 20 then block minutes 60
    fw# commit
    fw> show blocked
    ```

**Protection › Automatic blocks** shows who is blocked, and lets somebody back. `unblock 203.0.113.5` does the same.

## The limits

| Limit | Counts for each sender | Useful for |
| --- | --- | --- |
| `new-per-minute` | New connections in a minute | Password guessing, floods |
| `open` | Connections open at the same time | Programs that hold a server busy |
| `scans` | Different targets in a minute, each an address with a port. The same one again does not count | Port scans, malware that looks for others |

For example, a mail server that nobody may flood, and devices inside that may not search the servers:

=== "Web interface"

    Under **Limit each sender** in the policy, fill in one limit or several, and choose what happens **Above a limit**.

    ![A mail server with limits](images/gui/limits/policies+mail.png)

    ![Devices that may not search the servers](images/gui/limits/policies+no-search.png)

=== "Command line"

    ```
    fw# set zone servers interface eth2
    fw# set policy mail from outside to inside service smtp action allow guard new-per-minute 30 open 10
    fw# set policy no-search from inside to servers action continue guard scans 30 then block
    ```

- `then limit`, which counts unless you choose otherwise, drops only the connections that are too many.
- `then block` drops **all new connections** of the sender from that zone, whatever they are for, for 10 minutes or
  as many as `minutes` says. A device inside can still open the web interface and SSH of the firewall, if its zone may.
- Open connections go on, and so do those that others open to the sender. So nobody can cut you off from a server by
  sending packets in its name.
- Whoever should never be counted, such as your monitoring, needs a policy above that allows it.
- The zone counts and not only the policy: a sender that one policy blocks reaches nothing from its zone, not even what
  a policy further up allows.

## Good to know

- **Start with high numbers for devices inside.** A web page can open dozens of connections to different servers,
  so for traffic to the internet begin with `scans 300` and look at the log. Between your own zones, 30 is a lot.
- Many people can share one address, such as a mobile network or an office. Give a public website room for that.
- With IPv6, a sender on the internet counts with its whole /64 network. Inside, each device counts for itself.
- The log shows each limit with the entries `limit:new`, `limit:open` and `limit:scan`. In a flood it has only some of them.
- A device inside that scans, or that gets blocked, raises the [alert](monitoring.md) `behaviour`. With `reason scan` or
  `reason flood` it also goes into [quarantine](quarantine.md). From the internet there is no alert, because scans never stop there.
- For a [published service](published-services.md), the limit counts connections to its port. Services that share a port
  also share their limits, because the name of the website shows only later.
- A policy with [apps](apps.md) can't have limits, because the app shows only after a connection has begun.
- A commit begins all counts anew, and lets blocked senders back. One that goes on is blocked again within a moment.
- In a [cluster](cluster.md), each firewall counts for itself.
- A flood that fills your line has to be stopped by your provider. No firewall at your end of the line can do that.
