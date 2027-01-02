# Threat blocking

Drops traffic from and to addresses on lists of attackers and criminals, before
any policy looks at it. It is off until you turn it on:

=== "Web interface"

    1. **Protection › Threat center › Threat blocking**: choose **On**. This picks the recommended lists and the zones where the firewall hides inside addresses.
    2. Turn other feeds on or off under **Feeds** and **Predefined feeds**, and set the zones where the internet comes in under **Settings**. Each feed is an address object.
    3. Commit.

    ![The page Threat blocking](images/gui/threat-blocking/threats.png)

=== "Command line"

    ```
    fw# set address drop type feed catalog spamhaus-drop
    fw# set address attackers type feed catalog dshield
    fw# set threat-blocking enabled zone outside list drop list attackers
    fw# commit
    fw> show threats
    fw> show log threat
    ```

- `show threat-feeds` describes the ready-made lists, who makes them and their
  terms. The firewall downloads them from their makers, not more often than they
  allow. Feeds that need a key, TAXII and MISP are described under
  [threat center](threat-center.md#add-a-source).
- A list is an address object, so policies can use it as well. `tor-exits` is
  meant for that: it is not dangerous as such.
- Senders are judged in the zones you name, where the internet comes in.
  Elsewhere the destination counts. A device inside that tries to reach a listed
  address shows up in `show threats` and raises an alert, because it may be
  infected.
- When a list gains an address, connections with it end.
- The driver of the network card drops listed senders before the kernel spends
  time on them (XDP), if the driver can and everything on that port is in the
  zones you named. Otherwise the firewall rules do it. `show threats` tells
  which. A card may lose its link for a moment when this starts.
  The setting [XDP](home-network.md#xdp-and-other-offloads) of the port turns it off.
- Each sender and each pair of device and destination is logged once a minute at
  most. The counts have every packet.

## Set up a feed

Each feed has its own switch, action, direction, zones and update interval. A new
feed is best tried with **Log only** first: look at its hits for a few days, then
let it block.

=== "Web interface"

    1. Under **Feeds**, press **Add custom feed**, or the pencil of a feed that is there.
    2. Enter the address of the list. The format is detected.
    3. Choose **Action**, **Direction** and **Source zones**, save and commit.

    ![Feeds with their own action, hits and overlap](images/gui/threat-blocking/threats~feeds.png)

=== "Command line"

    ```
    fw# set address partners type feed url "https://feeds.example.com/bad.csv" refresh-minutes 120
    fw# set threat-blocking list partners rule partners action log direction out zone inside
    fw# commit
    fw> show threat-sources
    fw> threat refresh partners
    ```

| Setting | Choices |
| --- | --- |
| Action | `block` drops. `alert` lets it pass, writes to the log and notifies about devices inside. `log` only writes to the log |
| Direction | `in` stops connections that listed addresses open, `out` those that are opened to them, `both` stops all traffic and is the default |
| Zones | Only connections that arrive through these zones. Empty means all |

- The download can have one address per line, be a table such as CSV with the
  addresses in any column, or be JSON, also with STIX indicators.
- A feed that blocks wins over others that only log, whatever their order.
- **Unique** counts the entries that no other active feed has. A feed with at
  least 90% of its entries in another one is marked as redundant.
- A feed that has a DNS server you use, or a well-known public one, gets a
  warning, because such a feed stops harmless traffic.
- A feed that is turned off stays as an address object, with its key.
- A feed that blocks only one direction or only in some zones, or does not block,
  is left to the firewall rules instead of XDP.

## Allow or block single entries

Entries of your own count more than every feed. They can have a reason and an
end, and remember who added them and when.

=== "Web interface"

    1. Under **Allowlist and blocklist**, press **Add entry**.
    2. Enter an address, network, range or domain, and choose **Allow** or **Block**.
    3. Fill in **Only for these feeds**, **Reason** and **Expires** if you want, save and commit.

    ![Entries that count more than the feeds](images/gui/threat-blocking/threats~allowlist-and-blocklist.png)

=== "Command line"

    ```
    fw# set threat-blocking override 198.51.100.40 action allow reason "Mail relay of a customer" until 2030-06-30T00:00:00Z
    fw# set threat-blocking override 198.51.100.77 action allow list attackers reason "Ticket 4711"
    fw# set threat-blocking override 203.0.113.0/24 action block reason "Scans us every night"
    fw# commit
    fw> threat allow address 198.51.100.41 days 30 reason "Partner tests until February"
    ```

    The last command takes effect at once, without a commit, and fills in who added it.

This is the order. The first line that fits decides:

1. Private addresses always pass.
2. Entries that allow.
3. Address objects under `exception`, in the web interface **Allowlisted address objects**.
4. Entries that block.
5. The feeds. An entry that allows an address only for some feeds does not stop the others.

An entry has no effect after its end. It stays in the list, marked **Expired**,
until you delete it.

**Domains** are enforced by [DNS filtering](dns-filtering.md), which has to be on.
Threat blocking itself can be off. An allowed domain passes all lists of the DNS
filter for all devices, and a blocked one gets no answer. Both include the
names below it, and the closest entry counts: with `example.com` blocked and
`www.example.com` allowed, only the latter is answered.

## Import and export

**Export** saves the entries as a CSV file. **Import** reads such a file, a list
with one entry per line and an optional reason after `#`, a hosts file, or a list
of domains in the style of AdBlock. Lines that are none of these are skipped and
counted before you import. The result goes to the draft.

On the command line, `show configuration threat-blocking` prints the entries.

## Find out which feed has something

=== "Web interface"

    1. Enter an address, network, domain, URL or file hash under **Indicator lookup**.
    2. The result says what happens to it now and why, and lists every feed, DNS list and signature with it, since when, and recent threats.
    3. Press **Allow**, **Block**, or **Allow for this feed**. This takes effect at once.

    ![A search for an address in all feeds](images/gui/threat-blocking/_lookup.png)

=== "Command line"

    ```
    fw> show threat-lookup 198.51.100.23
    fw> show threat-lookup https://cdn.example.com/file.js
    ```

The search only looks in what the firewall already downloaded. **Nothing is sent
outside.** Of a URL only the host is searched. A file hash is only found in
signatures, because malware scanning cannot be searched. "First download" means
that the feed had the entry from the start, so its age is unknown.

Every threat in the [threat center](threat-center.md) has a link **Look up in feeds**.

## Update lists

`refresh-minutes` of an address object of the type `feed` or `dns` is how often the firewall updates it.
`threat refresh` downloads a feed now, unless its maker does not allow that yet.
