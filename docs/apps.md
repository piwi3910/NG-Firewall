# Policies by app

<!-- pictures: set interface eth2 mode static address 192.168.20.1/24; set zone guest interface eth2 access dns access ping -->

A policy can name apps, on any port, and whole categories of them:

=== "Web interface"

    1. **Policies and objects › Policies**: choose **Application control** in a policy. Whole categories are in the list too.
    2. **Policies and objects › Application control**: **Add app** for something of your own. The page also shows all known apps, by category and with a search.

    ![A policy against streaming](images/gui/apps/policies+no-streaming.png)

    ![An app of your own](images/gui/apps/apps+erp.png)

=== "Command line"

    ```
    fw# set policy no-streaming from guest to outside app video app tiktok action reject
    fw# set app erp domain erp.example.com
    fw# set policy work from inside to outside app erp app teams action allow
    fw# commit
    fw> show apps video
    fw> show apps netfl
    ```

The firewall knows over 1,400 apps in 31 categories, from streaming and games to banks, smart homes,
databases and machines in a factory. In the web interface, **Application control** lists them by category, with a
search. On the command line, `show apps` does, and in a policy the Tab key completes the name.

## How it finds the app

The app shows in the first data of a connection: the server name that TLS, QUIC
and HTTP ask for, or how protocols such as SSH, BitTorrent or WireGuard start.
Until then the connection waits. The packet that tells the app is held until the
policies have decided, so it never leaves when the app is forbidden. After that
the connection takes the fast path like any other.

- `web` stands for websites that no app in the list matches, `unknown` for
  connections that nothing recognizes, such as encrypted BitTorrent.
- Protocols such as SSH, PostgreSQL or Modbus are recognized by what they say. Some that say
  little, such as SNMP or RADIUS, only on their usual port.
- `set system identify-apps` finds the app of every connection for the log.
- When the classifier, `kvguard-apps`, does not run, connections count as `unknown`:
  policies that need an app do not match, the others go on.
- A browser that encrypts the server name (ECH) shows only the name of its
  provider, such as Cloudflare. Apps that make calls directly between two people
  count as `stun`.

## Your own apps

An app of your own goes by the names of its servers. With the name of a known app or category, yours
takes its place. A policy that names it is then only about your servers.

## After an update

Updates of the firewall bring more apps, so a policy can decide differently about a website or
protocol that got a name:

- It no longer counts as `web` or `unknown`. A policy that only allows `web` stops allowing it.
- It counts for its category. A policy about `video` is also about new video services.
- When a part of an app gets a name of its own, the old name still stands for it. A policy about
  `google` still covers `google-maps`.

To allow browsing in general, allow the services `http`, `https` and `quic` without naming an app,
and deny the apps you do not want in a policy above it. New apps then change nothing about what is
allowed, except in the categories you deny.

## Where the list comes from

The list is `internal/apps/apps.txt`. Most domains come from
[domain-list-community](https://github.com/v2fly/domain-list-community) (MIT), the others are in the list itself. To
bring them up to date, run `internal/apps/update.sh`. `internal/apps/check.py` finds domains that no
longer exist.
