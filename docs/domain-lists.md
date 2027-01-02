# Domain lists

A domain list is a named list of domains, such as `example.com`. You block it, allow it or leave it out of inspection by its name.
Change the list once, and it changes wherever it is used. Other firewalls call this a URL or FQDN object.

These fields take domain lists, next to domains that you type:

| Where | Fields |
| --- | --- |
| [Web filters](web-filter.md) | **Custom blocklist** and **Allowlist** |
| [Proxy](proxy.md#filters) | **Blocked domains** |
| [DNS filtering](dns-filtering.md) | **Never block**, for everybody and for a device group, and **Detection exceptions** |
| [SSL inspection](decryption.md#what-stays-closed) | **Excluded domains** |
| [Malware scanning](malware-scanning.md#settings) | **Scan exceptions (domains)** |

## Your own domain lists

=== "Web interface"

    **Policies and objects › Domain lists**: **Add domain list**. Enter domains, choose other lists to include, or both. You can paste
    several domains at once.

    ![A domain list](images/gui/domain-lists/domain-lists+banking.png)

    ![All domain lists, and what uses them](images/gui/domain-lists/domain-lists.png)

=== "Command line"

    ```
    fw# set domain-list banking description "Banks and payments"
    fw# set domain-list banking domain bank.example.com domain pay.example.net
    fw# set domain-list trusted domain example.org member banking
    fw# commit
    ```

A domain includes every name below it, so `example.com` is also for `www.example.com`.

## Use them

<!-- pictures: set domain-list banking domain bank.example.com; set domain-list trusted domain example.org member banking -->

The fields above offer your lists while you type, and **New** beside them adds one. Typed domains and lists can stand side by side:

=== "Web interface"

    1. **Protection › SSL inspection**, part **Exclusions**: choose the list `banking` under **Excluded domains**.
    2. **Protection › Web filters**: open a filter, and choose the list `trusted` under **Allowlist**.

    ![A web filter with a domain list](images/gui/domain-lists/web-filters+office.png)

=== "Command line"

    ```
    fw# set decryption except-host banking except-host portal.example.com
    fw# set web-filter office category social allow trusted
    fw# set dns-filter allow trusted
    fw# commit
    ```

## Good to know

- A list has domains only. Parts of a website, such as `example.com/games`, are typed in the [proxy](proxy.md#filters), and addresses
  are typed in the web filter.
- The name of a list has no dot, so it cannot be mistaken for a domain such as `example.com`. If a domain without a dot, such as `lan`, is
  also the name of a list, the list counts.
- A list that is still used somewhere cannot be deleted with a commit. Remove it there first.
- When somebody removes a domain of a list in the screens of the DNS filter, the field there gets the domains that are left. The list itself stays as it was.
- A list has up to 5,000 domains. For long lists that others maintain, use the categories of the web filter or the lists of the DNS filter.
