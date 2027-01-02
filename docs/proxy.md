# Proxy

Other names for this are explicit proxy, forward proxy and web gateway. You set a device or a program
to use it, and the firewall makes its connections: to websites, to FTP servers, and with SOCKS to anything else.

It is for devices inside that go out. To offer servers of your own to others, use the
[reverse proxy and load balancer](published-services.md).

Most networks do not need it, because the firewall already filters everything that passes through. It helps when

- a program or a company policy asks for a proxy,
- only chosen programs may reach the internet, and the rest of the device may not,
- people must sign in before they get to the internet,
- old FTP programs have to get out.

This is not for websites of your own that others visit. For those, see [published services](published-services.md).

## Turn it on

=== "Web interface"

    1. **Protection › Proxy**: choose **On**.
    2. Under **Settings**, choose the zones whose devices may use it. Save and commit.
    3. Enter what stands under **Client configuration** on each device.

    ![The proxy and what to enter on devices](images/gui/proxy/proxy.png)

=== "Command line"

    ```
    fw# set proxy from inside
    fw# set proxy enabled
    fw# commit
    fw> show proxy
    ```

| For | Port | Notes |
| --- | --- | --- |
| HTTP and HTTPS | 3128 | Browsers and most programs. The same port is for both |
| SOCKS 4, 4a and 5 | 1080 | Any program that makes TCP connections. Let the proxy look up names (`socks5h`) |
| FTP | 2121 | Sign in as `user@server`, such as `anonymous@ftp.example.com` |

Devices use the address that the firewall has in their network. To try it from a computer:

```
curl -x http://192.168.1.1:3128 https://example.com
curl -x socks5h://192.168.1.1:1080 https://example.com
```

Only the zones you choose can connect, and the firewall refuses a zone where the internet comes in. So nobody
outside can hide behind your address.

## What is filtered

Each connection of the proxy goes through the firewall as if the device had made it itself. So the
[policies](policies.md) decide as always, by zone, address, user, device, [app](apps.md) and time, and with the
[web filter](web-filter.md), [SSL inspection](decryption.md), [malware scanning](malware-scanning.md),
[intrusion prevention](intrusion-prevention.md) and [bandwidth](bandwidth.md) of the policy. The [log](monitoring.md) and
[reports](reports.md) show the device. The proxy gives nobody access that they do not have without it,
neither to other zones nor to the firewall.

## Filters

On top of that, the proxy has filters of its own, for everybody who uses it. They use the same objects as policies: a
[web filter](web-filter.md), [applications](apps.md) and their categories, and [file types](file-types.md).

=== "Web interface"

    **Protection › Proxy**, part **Settings**: choose a **Web filter**, **Blocked applications** and **Blocked file types**. Each list
    also has an entry to add one that is not there yet.

    ![The filters of the proxy](images/gui/proxy/proxy~settings--filters.png)

=== "Command line"

    ```
    fw# set web-filter everybody category porn category gambling
    fw# set proxy web-filter everybody
    fw# set proxy block-app bittorrent block-app tiktok
    fw# set proxy block-file-type executables block-file-type office-macros
    fw# set proxy block-site example.org/videos block-site */ads/
    fw# set proxy ftp-read-only
    fw# commit
    ```

- The filters of the proxy come first. What they let through still has to pass the policies.
- For other rules for some people, devices or times, use the web filter, the apps and the file types of a policy instead.
- `block-site` is for single websites, and for parts of a website such as `example.org/videos`, which a web filter does not know. A name
  includes every name below it. [Domain lists](domain-lists.md) work too.
- In an encrypted connection the proxy only sees the name of the site. So parts of a site and file types only work for pages without
  encryption and for FTP. For the others, [block file types in a policy](file-types.md#block-them-in-a-policy) with SSL inspection.
- `block-file exe` is how earlier versions blocked extensions. It still works, by name only.

## Allow the internet only through the proxy

Give the connections of the proxy a [tag](tags.md), allow that tag, and refuse the rest:

=== "Web interface"

    1. **Policies and objects › Traffic tags**: **Add traffic tag**, such as `proxied`.
    2. **Protection › Proxy**, part **Settings**: choose it under **More settings** as **Traffic tag**.
    3. **Policies and objects › Policies**: add a policy that allows with **Match tag**, and one after it that rejects the rest.

    ![The policy for the connections of the proxy](images/gui/proxy/policies+only-proxy.png)

    ![The policy for all others](images/gui/proxy/policies+not-directly.png)

=== "Command line"

    ```
    fw# set tag proxied number 100
    fw# set proxy tag proxied
    fw# set policy only-proxy from inside to outside tag proxied action allow
    fw# set policy not-directly from inside to outside action reject
    ```

Put both above the other policies from that zone. Devices that do not use the proxy then have no internet.

## Ask people to sign in

=== "Web interface"

    1. **Protection › Proxy**, part **Settings**: turn on **Require authentication**. Save and commit.
    2. **Policies and objects › Policies**: choose people or groups in the policies that should depend on them.

    ![Asking for a name and password](images/gui/proxy/proxy~settings--sign-in.png)

=== "Command line"

    ```
    fw# set proxy sign-in
    fw# commit
    ```

People use their [account](users.md) of this firewall, or of a directory (LDAP or RADIUS) that it asks. Policies for users then know who it is, and with [reports](reports.md) turned on, the log too.
A few things to know:

- The name counts for the whole device for 12 minutes after its last use, so also for its direct connections. On a device that several
  people use at the same time, the last one counts.
- Accounts with a code from an app (second factor) cannot sign in here, because proxies have no way to ask for it.
- SOCKS 4 and FTP have no password for the proxy. They work after somebody signed in on that device through HTTP or SOCKS 5.
- Between the device and the firewall, the password is not encrypted. Use this in networks that you trust.

## Let devices find it

=== "Web interface"

    **Protection › Proxy**, part **Settings**: turn on **Auto-configuration (WPAD and PAC)**.

    ![Devices learn where the proxy is](images/gui/proxy/proxy~settings--announce.png)

=== "Command line"

    ```
    fw# set proxy announce
    fw# commit
    ```

The firewall then offers a script at `http://192.168.1.1:3128/proxy.pac` and names it in DHCP. Windows follows that when *Automatically detect settings* is on.
Most phones and Macs need the address of the script in their network settings. The script sends addresses in your own network directly.

## Settings

| Setting | Meaning |
| --- | --- |
| `set proxy source office` | Only devices in this address object, instead of everyone in the zones |
| `set proxy protocol http` | Only this protocol. Without it all three: `http`, `socks` and `ftp` |
| `set proxy tenant-restriction office-accounts` | Which accounts people may use in cloud services, unless the policy has its own [tenant restriction](company-accounts.md#through-the-proxy) |
| `set proxy http-port 8080` | Another port. Also `socks-port` and `ftp-port` |

## What it cannot do

- UDP does not go through SOCKS, and neither do connections that a server opens to a program (BIND). Browsers then use TCP.
- FTP with encryption (FTPS) and SFTP do not work on the FTP port. Use them through SOCKS.
- On servers with FTP on another port than 21, a policy has to allow the ports for the files as well.
- It keeps no copies of pages (cache). Nearly all pages are encrypted, so that would help little.
- Zones with interfaces in a VRF, and guest networks with a sign-in page, cannot use it.
