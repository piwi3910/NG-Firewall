# DNS filtering

Blocks the names of advertising, malware and other sites for every device that
asks the firewall, so for all zones with `dns` access. It is off until you turn
it on, and uses nothing until then.

=== "Web interface"

    1. **Network › DNS**: choose **On** under **Nexora: block advertising, malware and other names** and commit. The page shows when it runs, usually after one to two minutes.
    2. When the filter runs, its own screens appear below on the same page, under **All settings of Nexora**. Choose there what to
       block for whom, and add lists and groups of devices. A change in them works at once, without a commit.

    ![The switch of DNS filtering](images/gui/dns-filtering/dns~nexora-block-advertising-malware-and-other-names.png)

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

## Suspicious questions

A list only knows what somebody saw before. So the firewall also looks at how devices ask:

- **Tunnels:** a program hides data in names, such as `mzxw6ytb.t.example.com`, to get it out past every policy. A
  device counts if it asks for at least 60 different names below one domain within ten minutes, and they are long or of an unusual
  kind.
- **Random names:** malware tries many made-up domains until one answers. A device counts after 20 random-looking domains within ten
  minutes that do not exist.

You get an alert, unless you turn this off. The firewall can also stop the domain of a tunnel for everybody. To cut the
device off as well, add the reason `dns` to [quarantine](quarantine.md):

=== "Web interface"

    **Network › DNS**, part **Suspicious questions**: choose what happens, then **Save to draft** and commit. The devices that were
    found are listed below it. **Never suspicious** is for a program that you know.

    ![Suspicious questions](images/gui/dns-filtering/dns~suspicious-questions.png)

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
- If another DNS server inside asks for your devices, the firewall sees only that server. Add it to
  the exceptions of quarantine, or it would be the one that is cut off.

### New domains

Many attacks use a domain that was registered days ago. **Block new domains** on the same page adds a list with all of them
from the last seven days. It also stops new websites that are harmless, and has over two million names. By
Nexora's own measurements, that takes roughly 60 MB of memory, and about 150 MB more while the list is updated:

```
fw# set dns-filter list "New domains" url https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd7.txt
```

The list is made by [HaGeZi](https://github.com/hagezi/dns-blocklists) without any promise, and does not change every day.

## Good to know

- It is [Nexora](https://github.com/azrtydxb/nexora) in a container. Its screens
  are on the page DNS, with the questions of each device. They need no
  sign-in of their own.
- A change in those screens works at once and is saved in the configuration as
  its own version. A draft that somebody works on keeps its other changes. The
  screens wait while a commit is not confirmed. What a central server manages
  goes back at once when somebody changes it there.
- While the filter does not answer, devices get answers without it within a few
  seconds. The filter does not need Kubernetes to go on.
- Local names, forwarders and encrypted DNS work the same with and without it.
- The firewall's own DNS server always runs, and Nexora stands in front of it for your devices. Names of your
  own belong to that server (`dns host`), so they also work while Nexora is off. Only an answer for one group of
  devices, or another name as the answer, needs `dns-filter rewrite`.
- The screens of Nexora also set where it looks names up (servers with DNS over TLS or HTTPS, or by itself), DNSSEC,
  who may ask, and its cache. Once you change something there, Nexora asks the firewall only for your own names,
  devices and domains with other servers. Then the DNS servers of your network, their encryption and the protection against
  outside names with inside addresses no longer count for your devices. Nexora has a switch of its own for the last, under
  **Settings**. The command line has the same as `dns-filter upstream`, `dns-filter forward-zone` and `dns-filter option`:

    ```
    fw# set dns-filter upstream quad9 protocol dot address 9.9.9.9:853 tls-name dns.quad9.net
    fw# set dns-filter option resolver.cache_min_ttl value 60
    fw# set dns-filter forward-zone corp.example address 10.0.0.53:53
    ```

- Users, API tokens and engines of Nexora have no screen here, because the firewall takes care of them.
- `set dns-filter intercept` also catches devices that ask another DNS server.
  It cannot catch encrypted DNS, such as in some browsers.
- Some lists are only free for non-commercial use, also one of those against malware. Categories that
  use them need `accept-terms`.
- It keeps the last 50,000 questions in memory, not on disk.
