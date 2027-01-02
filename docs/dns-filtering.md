# DNS filtering

Blocks the names of advertising, malware and other sites for every device that
asks the firewall, so for all zones with `dns` access. It is off until you turn
it on, and uses nothing until then.

=== "Web interface"

    1. **Protection › DNS filtering**: choose **On**.
    2. Under **Blocked categories**, choose **Everyone** for each kind of sites that nobody should reach. **Groups** means
       only the device groups that name it.
    3. Commit. The page shows when the filter runs, usually after one to two minutes.

    ![The page DNS filtering](images/gui/dns-filtering/dns-filtering.png)

=== "Command line"

    ```
    fw# set dns-filter enabled
    fw# set dns-filter accept-terms
    fw# set dns-filter category malware for everyone
    fw# set dns-filter category adult for groups
    fw# set dns-filter list mine url https://example.com/names.txt
    fw# set dns-filter group kids network 192.168.1.32/28 category adult
    fw# commit
    fw# exit
    fw> show dns-filter
    ```

Each kind of sites has several lists behind it. Click the number of names, or **Lists**, to see how many names each list has and
when it was downloaded, and to choose others. Some lists are only free for non-commercial use, also one of those against malware.
The page asks before it uses them. On the command line, this is `accept-terms`.

## See what devices ask for

=== "Web interface"

    **Protection › DNS filtering › Activity** shows how many names devices asked for, what was blocked and why, and each
    question. Click a name, a category or a device to see only its questions. **Add to allowlist** next to a blocked name adds it to the
    exceptions in the draft.

    ![The page DNS activity](images/gui/dns-filtering/dns-activity.png)

    The cards **DNS queries** and **Blocked DNS queries** show the same on a [dashboard](dashboards.md).

=== "Command line"

    ```
    fw> show dns-activity
    fw> show dns-questions
    fw> show dns-lists
    ```

The filter keeps the last 50,000 questions in memory, not on disk. So they are gone after a restart.

## Other rules for some devices

For a device in a group, only the categories and lists of the group count, and not those for everyone.

=== "Web interface"

    1. **Protection › DNS filtering**: choose **Groups** for the kinds of sites that only some devices must not reach.
    2. **Protection › DNS filtering › Device groups**: press **Add device group**. Enter its addresses, and what to block for it.

    ![A device group](images/gui/dns-filtering/dns-groups+kids.png)

=== "Command line"

    ```
    fw# set dns-filter category games for groups
    fw# set dns-filter group kids network 192.168.1.32/28
    fw# set dns-filter group kids category adult
    fw# set dns-filter group kids category games
    fw# set dns-filter group kids safe-search google
    ```

To block names for a person or a zone, use a [web filter](web-filter.md) in a policy.

## Suspicious questions

A list only knows what somebody saw before. So the firewall also looks at how devices ask:

- **Tunnels:** a program hides data in names, such as `mzxw6ytb.t.example.com`, to get it out past every policy. A
  device counts if it asks for at least 60 different names below one domain within ten minutes, and they are long or of an unusual
  kind.
- **Random names:** malware tries many made-up domains until one answers. A device counts after 20 random-looking domains within ten
  minutes that do not exist.

You get an alert, unless you turn this off. The firewall can also stop the domain of a tunnel for everybody. To cut the
device off as well, add a [quarantine rule](quarantine.md#rules) with the trigger `dns`:

=== "Web interface"

    **Protection › DNS filtering**, part **DGA and DNS tunneling detection**: choose what happens, then **Save to draft** and commit. The devices that were
    found are listed below it. **Detection exceptions** is for a program that you know.
    It takes domains and [domain lists](domain-lists.md), and so does **Never block**.

    ![Suspicious questions](images/gui/dns-filtering/dns-filtering~dga-and-dns-tunneling-detection.png)

=== "Command line"

    ```
    fw# set dns-filter enabled
    fw# set dns-filter suspicious action block hours 24
    fw# set dns-filter suspicious ignore example.com
    fw# commit
    fw# exit
    fw> show dns-finds
    fw> clear dns-find 192.168.1.32 example.net
    ```

- It works while the filter runs, for devices that ask the firewall. It does not see encrypted DNS to somebody else.
- A tunnel that sends very little, less than about six names a minute, is not found. Neither are random domains made of real words.
- Domains of well-known makers whose programs ask for many names, such as virus scanners, are left out. Somebody who controls names
  there could use them.
- If another DNS server inside asks for your devices, the firewall sees only that server. Add a
  [quarantine override](quarantine.md#overrides) for it, or it would be the one that is cut off. One that the firewall itself asks is
  [protected](quarantine.md#protected-infrastructure) already.

### New domains

Many attacks use a domain that was registered days ago. **Newly registered domains (NRD)** under **Blocked categories** adds a list with all of them
from the last seven days. It also stops new websites that are harmless, and has over two million names. By
Nexora's own measurements, that takes roughly 60 MB of memory, and about 150 MB more while the list is updated:

```
fw# set dns-filter list "New domains" url https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd7.txt
```

The list is made by [HaGeZi](https://github.com/hagezi/dns-blocklists) without any promise, and does not change every day.

## Zones of your own

The filter can also be the DNS server for whole domains, for your devices or for the internet. For a few names inside,
own names on the page **DNS servers** are easier, and they also work while the filter is off.

=== "Web interface"

    1. **Network › DNS › DNS zones**: press **Add DNS zone**. Enter the domain and the address of this firewall.
    2. **Records** next to the zone opens its records.
    3. To sign the zone, turn on **DNSSEC signing**. After the commit, **DS record** shows what your registrar needs.

    The same page has other answers for some networks (views), copies from and for other servers, their keys, catalogs, response
    policy zones (RPZ) and trusted DNSSEC keys.

    ![The page DNS zones](images/gui/dns-filtering/dns-zones.png)

=== "Command line"

    ```
    fw# set dns-filter hosted zone/house.example settings "{\"kind\":\"primary\",\"soa\":{\"mname\":\"ns.house.example.\",\"rname\":\"hostmaster.house.example.\"}}"
    fw# set dns-filter hosted zone/house.example record "house.example. 3600 NS ns.house.example."
    fw# set dns-filter hosted zone/house.example record "ns.house.example. 3600 A 192.168.1.1"
    fw# set dns-filter hosted zone/house.example record "www.house.example. 300 A 192.168.1.10"
    fw# commit
    fw# exit
    fw> show dns-zones
    ```

The configuration has all of this as `dns-filter hosted`, so going back to an earlier version also brings
back your zones. The name says what an item is:

| Name | What it is |
| --- | --- |
| `zone/example.com` | A zone, with its records |
| `view/example.com/inside` | Other answers for some networks |
| `catalog/example.com` | A list of zones for other DNS servers |
| `rpz/example.com` | A response policy zone: rules for answers, as a file or from another server |
| `key/example` | A key for transfers and dynamic updates |
| `trust-anchor/example.com/12345` | A DNSSEC key that you trust, besides those of the internet |
| `no-validation/example.com` | A domain whose signatures are not checked for a while |
| `odoh` | Oblivious DNS over HTTPS |

The settings are those of [Nexora's API](https://github.com/azrtydxb/nexora/blob/main/docs/operations.md), as JSON.

- Zones answer only while Nexora runs, and the firewall itself does not see them.
- Everybody who may ask the firewall gets answers from your zones, unless the zone or **Networks that may ask** says otherwise. For questions
  from the internet, the zone `outside` needs `dns` access. Limit **Recursion ACL** under **Resolver settings** to your own networks first, so
  that strangers get only answers from your zones.
- Secrets of keys are encrypted in the configuration file. The private keys of a signed zone are not in it. If Nexora loses its
  database, the zone gets new ones, and you must give the new DS record to your registrar.
- Not saved in the configuration: records that other programs change (dynamic updates), zones with more than 5000 records, and
  response policy files above 256 KiB. They stay in Nexora only.

## Lists, records and servers

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `refresh-minutes` | List: how often to download it. Empty means once a day |
| `ttl` | Rewrite: seconds that devices may cache the answer. Empty means 300 |
| `timeout` | Upstream server: milliseconds to wait for an answer. Empty means 2000 |
| `validate` | Forward zone: check the DNSSEC signatures of its answers |
| `safe-search` | Filter adult results of `google`, `youtube`, `bing` and `duckduckgo`, for everyone or for a group of devices |


Download a list at once, get a secondary zone again, or change the DNSSEC keys of a zone:

```
fw> update dns-list mine
fw> dns-zone house.example refresh
fw> dns-zone house.example renew-key
```

`renew-main-key` starts with a new key-signing key, whose DS record the registrar has to get. Say `main-key-known` when it has.

## Good to know

- It is [Nexora](https://github.com/azrtydxb/nexora) in a container. Everything here is part of the configuration, so it counts
  after a commit and comes back when you go back to an earlier version.
- Nexora's own screens are still there, behind a link at the end of the page DNS filtering. A change in them works at once and
  is saved in the configuration as its own version. A draft that somebody works on keeps its other changes. The
  screens wait while a commit is not confirmed. What a central server manages
  goes back at once when somebody changes it there.
- While the filter does not answer, devices get answers without it within a few
  seconds. The filter does not need Kubernetes to go on.
- Local names, forwarders and encrypted DNS work the same with and without it.
- The firewall's own DNS server always runs, and Nexora stands in front of it for your devices. Names of your
  own belong to that server (`dns host`), so they also work while Nexora is off. Only an answer for one group of
  devices, or another name as the answer, needs `dns-filter rewrite`.
- **Network › DNS › DNS servers** has a part **DNS filter resolver**: servers that only the filter asks, with DNS over TLS
  or HTTPS, looking names up without a provider, DNSSEC, who may ask, and its memory. With servers of its own, the filter asks the
  firewall only for your own names,
  devices and domains with other servers. Then the DNS servers of your network, their encryption and the protection against
  outside names with inside addresses no longer count for your devices. The filter has a switch of its own for the last, under
  **Resolver settings**. Tracing of queries is under [Telemetry](telemetry.md#traces-of-dns-queries). On the command line:

    ```
    fw# set dns-filter upstream quad9 protocol dot address 9.9.9.9:853 tls-name dns.quad9.net
    fw# set dns-filter option resolver.cache_min_ttl value 60
    fw# set dns-filter forward-zone corp.example address 10.0.0.53:53
    ```

- `set dns-filter intercept` also catches devices that ask another DNS server.
  It cannot catch encrypted DNS, such as in some browsers.
