# Web filter

A web filter decides which websites people may visit: by kind, such as gambling or adult websites, or by name.
You name it in a [policy](policies.md), so it holds for the zones, devices, people and times of that policy.

=== "Web interface"

    1. **Protection › Web filters**: **Add web filter**, and choose the kinds of websites to block.
    2. **Policies and objects › Policies**: open the policy that lets these devices to the internet, and add the part
       **Web filter**. **Open** beside it leads to the settings of the filter, and from there a link leads back.

    ![A web filter](images/gui/web-filter/web-filters+office.png)

    ![The policy with the filter](images/gui/web-filter/policies+office-internet.png)

    ![Filters, the test and the categories](images/gui/web-filter/web-filters.png)

=== "Command line"

    ```
    fw# set web-filter office category porn category gambling category malware category phishing
    fw# set web-filter office block tiktok.com allow museum.example.org
    fw# set zone office interface eth2 access dns
    fw# set policy office-internet from office to outside action allow web-filter office
    fw# commit
    ```

- `block` and `allow` take names of websites. Names below them count too, so `example.com` includes
  `www.example.com`. What is in `allow` is never blocked.
  Both also take [domain lists](domain-lists.md).
- `unnamed block` also stops connections that do not say to which website they go, such as those of many games,
  calls and VPNs. Without it they pass.
- **URL lookup** on the page tells which kinds a website belongs to, and what your filters do with it.

## Only some websites on school days

With `only-allowed` everything else is blocked. Together with [hours](policies.md#policies-with-hours), children
reach only the websites for school until the lessons are over, and more after that:

=== "Web interface"

    1. **Protection › Web filters**: add `school`, turn on **Allowlist mode: block all other websites**, and
       enter the websites. Add a second filter, `leisure`, for the free time.
    2. **Policies and objects › Time ranges**: add the free time.
    3. **Policies and objects › Policies**: add a policy with the filter `leisure` and the part **Schedule**.
       Below it, add one with the filter `school`.

    ![Only websites for school](images/gui/web-filter/web-filters+school.png)

    ![Both policies](images/gui/web-filter/policies.png)

=== "Command line"

    ```
    fw# set zone kids interface eth3 access dns
    fw# set web-filter school only-allowed allow khanacademy.org allow wikipedia.org allow wikimedia.org
    fw# set web-filter leisure category porn category gambling category violence
    fw# set time-range free-time period afternoon day monday day tuesday day wednesday day thursday day friday start 15:30 end 20:00
    fw# set time-range free-time period weekend day saturday day sunday
    fw# set policy kids-leisure from kids to outside during free-time action allow web-filter leisure
    fw# set policy kids-school from kids to outside action allow web-filter school
    fw# commit
    ```

Many websites need others for their pictures, videos or sign-in, as Wikipedia does here. The log shows what was
blocked, so you can add it.

## What the log says

Each blocked website is in the log with the policy, the filter and the reason, also when the policy does not log:

```
fw> show log webfilter:office
```

## Good to know

- **It goes by the name of the website.** The first data of a connection has the name, also when the rest is
  encrypted. The page and what someone does there stay hidden, so you can block `example.com` but not
  `example.com/games`.
- The browser says that the connection was reset. It cannot show a page that explains it, because the
  connection is encrypted for the website.
- A browser that hides the name (encrypted client hello, ECH) shows only that of a provider, such as
  Cloudflare. A VPN hides everything. Block the categories `vpn-proxies` and `doh` to make both harder.
- A policy that names a filter decides about all its traffic. What the filter blocks does not go on to the
  policies below.
- The website is known only after the way out and the server were chosen. So a policy with a filter cannot
  choose these, as with [apps](apps.md). A policy with the action `continue` above it can.
- With [SSL inspection](decryption.md) and [malware scanning](malware-scanning.md), the filter works the same way.
- When `kvguard-apps` does not run, no connection has a name. Then all pass, or none with `unnamed block`.
- [DNS filtering](dns-filtering.md) blocks names for a whole network or device before a connection starts. It
  has many more lists, but knows nothing of policies. Both work together.

## Where the lists come from

The categories are the [IPFire Domain Blocklist](https://www.ipfire.org/dbl), free for everybody under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The firewall downloads only the lists that a
filter names, straight from the IPFire project, and asks for changes twice a day. Before the first download a
category blocks nothing. People there also correct a website that is in the wrong list.

## Check a website

```
fw> show web-categories
fw> test website www.example.com
```

`show web-categories` lists the categories and how many websites they have. `test website` tells in which categories a
website is and what each web filter does with it.
