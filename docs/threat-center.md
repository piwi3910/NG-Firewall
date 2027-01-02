# Threat center

The threat center shows what all protections of the firewall found, in one live
feed: what it was, whether it was blocked, which device it was about and where
the other side is. From there you allow or block it with one click.

| Found by | What it reports |
| --- | --- |
| [Intrusion prevention](intrusion-prevention.md) | Signatures that matched, by severity and category |
| [Threat blocking](threat-blocking.md) | Traffic with addresses on a blocklist |
| [DNS filtering](dns-filtering.md) and [web filters](web-filter.md) | Names and sites in the categories malware, phishing and crypto mining |
| [Malware scanning](malware-scanning.md) | Files with malware |
| [WAF](web-firewall.md) | Attacks on websites you publish |
| DoS protection, [honeypot](decoy.md), [quarantine](quarantine.md), [automatic blocklist](automatic-blocks.md) | Floods, scans, and devices and senders that were cut off |

The feed is made from the [log](monitoring.md) in memory. It needs nothing
switched on, and protections that are off simply report nothing. **Nothing about
your traffic leaves the firewall**: signatures and lists are only downloaded.

## Watch threats live

=== "Web interface"

    1. Open **Protection › Threat center**.
    2. **Last 24 hours** counts threats by hour. Click a bar, a device, a country or a threat to filter the feed by it.
    3. The **Live feed** below updates every two seconds. Filter it by protection, device or result, or pause it.

    ![The threat center](images/gui/threat-center/threat-center.png)

=== "Command line"

    ```
    fw> show threat-center
    fw> show threat-center follow
    fw> show threat-center tablet
    ```

    The second command waits for new threats. The third only shows those with that word in them.

Each filter is part of the address of the page, so you can keep or share a link
such as `/threat-center?device=10.0.20.15&source=ips`.

The [dashboard](dashboards.md) **Security** has the cards **Live threats** and
**Threats by hour**. You can add them to any dashboard.

## Allow or block from the feed

=== "Web interface"

    1. Click a threat.
    2. Choose what to decide about, and press **Allow**, **Suppress** or **Block**.

    ![Details of a threat with its buttons](images/gui/threat-center/_threat.png)

=== "Command line"

    ```
    fw> threat allow signature 2024897
    fw> threat block category malware
    fw> threat block address 203.0.113.9
    fw> threat allow domain cdn.example.com days 30 reason "Used by the web shop"
    ```

| About | Allow or suppress | Block |
| --- | --- | --- |
| Signature | Adds a signature override that ignores it | Adds an override that drops |
| Category | Ignores the whole category | Drops the whole category |
| Address | Adds an [entry](threat-blocking.md#allow-or-block-single-entries) that no feed blocks | Adds an entry that is always blocked |
| Domain | Adds an entry that DNS filtering always answers | Adds an entry that gets no answer |

A decision is a version of its own and takes effect at once. Changes that wait in
your draft stay there. To undo it, go back one version on the page **History**.
Addresses need [threat blocking](threat-blocking.md) switched on, and only public
addresses can be blocked this way.

## Signatures and lists

**Protection › Threat center › Signatures and feeds** lists every source in use,
with its number of entries, when it was last downloaded and changed, how many
entries were new, and the last error. `show threat-sources` prints the same.

![Sources in use, and the ready-made ones](images/gui/threat-center/threat-sources.png)

## Add a source

=== "Web interface"

    1. Open **Protection › Threat center › Signatures and feeds**.
    2. Under **Predefined sources**, switch on what you want. Sources marked **free account** or **subscription** ask for your own key.
    3. Commit.

    ![The key of a source](images/gui/threat-center/_key.png)

=== "Command line"

    ```
    fw> show threat-feeds
    fw# set address abuseipdb type feed catalog abuseipdb key "YOUR-KEY"
    fw# set threat-blocking enabled zone outside list abuseipdb
    fw# set ips source standard catalog emerging-threats
    fw# set ips source et-pro catalog et-pro key "YOUR-CODE"
    fw# commit
    ```

The key is stored encrypted and is only sent to the host of that source.

| Source | For | Needs |
| --- | --- | --- |
| Spamhaus DROP, DShield, IPsum, Tor exits | Threat blocking | nothing |
| CrowdSec | Threat blocking | account, with the URL, user name and key of a blocklist integration |
| AbuseIPDB, LevelBlue (AlienVault) OTX | Threat blocking | account, free for non-commercial use |
| Recorded Future | Threat blocking | subscription |
| Emerging Threats Open, SSLBL and the other open sets | Intrusion prevention | nothing |
| abuse.ch URLhaus and ThreatFox | Intrusion prevention | account, free for non-commercial use |
| Snort Talos | Intrusion prevention | account. Free accounts get new rules 30 days later |
| Emerging Threats Pro, Secureworks | Intrusion prevention | subscription |

**Check the terms of each source for your use**: a source marked
**non-commercial** needs a paid plan in a company.

An empty list of signature sources means Emerging Threats Open. Once you add
another one, name it too, as above. The web interface does that for you.

## A server with TAXII or MISP

Any other list works as an address object of the type feed:

=== "Web interface"

    1. Open **Objects › Address objects** and add one of the type **Feed**.
    2. Leave **Predefined feed** at **Custom URL**, and choose the **Format**.
    3. Enter the address and, if the server asks for them, the user name and key.
    4. Turn the object on under **Feeds** on the page Threat blocking, and commit.

    ![Address object for a collection of a TAXII server](images/gui/threat-center/addresses=partners.png)

=== "Command line"

    ```
    fw# set address partners type feed format taxii url "https://taxii.example.com/api/collections/91a7b528/" username guard key "SECRET"
    fw# set address sharing type feed format misp url "https://misp.example.com" key "AUTH-KEY"
    fw# set address vendor type feed url "https://feeds.example.com/ips.txt" key "SECRET" key-header X-API-Key
    fw# set threat-blocking enabled zone outside list partners list sharing list vendor
    fw# commit
    ```

- **List**: a text file with one address, network or range in each line.
- **TAXII 2.1 (STIX)**: the address of a collection, ending in
  `/collections/ID/`. The addresses in its STIX indicators are used.
- **MISP**: the address of your MISP server. Published attributes of the types
  `ip-src` and `ip-dst` that are marked for detection are used.

Keys are only sent over https, and the certificate of the server has to be valid.
Certificates that a server signed itself are not accepted.

## Limits

- The log in memory holds a limited number of entries. On a busy firewall the
  last 24 hours can begin later than that.
- Feeds are updated as often as their makers allow. AbuseIPDB, for example, only
  allows a few downloads a day for a free account.
- Domains and file hashes in TAXII and MISP are not used, only addresses.
