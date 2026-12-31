# Policies by app

<!-- pictures: set interface eth2 mode static address 192.168.20.1/24; set zone guest interface eth2 access dns access ping -->

A policy can name apps, on any port, and whole categories of them:

=== "Web interface"

    1. **Firewall › Policies**: choose **Apps** in a policy. Whole categories are in the list too.
    2. **Firewall › Apps**: **Add app** for something of your own. The page also lists all known apps.

    ![A policy against streaming](images/gui/apps/policies+no-streaming.png)

    ![An app of your own](images/gui/apps/apps+erp.png)

=== "Command line"

    ```
    fw# set policy no-streaming from guest to outside app video app tiktok action reject
    fw# set app erp domain erp.example.com
    fw# set policy work from inside to outside app erp app teams action allow
    fw# commit
    fw> show apps video
    ```

The app shows in the first data of a connection: the server name that TLS, QUIC
and HTTP ask for, or how protocols such as SSH, BitTorrent or WireGuard start.
Until then the connection waits. The packet that tells the app is held until the
policies have decided, so it never leaves when the app is forbidden. After that
the connection takes the fast path like any other.

- `web` stands for websites that no app in the list matches, `unknown` for
  connections that nothing recognizes, such as encrypted BitTorrent.
- `set system identify-apps` finds the app of every connection for the log.
- When the classifier, `ngfw-apps`, does not run, connections count as `unknown`:
  policies that need an app do not match, the others go on.
- A browser that encrypts the server name (ECH) shows only the name of its
  provider, such as Cloudflare. Apps that make calls directly between two people
  count as `stun`.

The list is in `internal/apps`. The domains come from
[domain-list-community](https://github.com/v2fly/domain-list-community) (MIT). To
bring them up to date, run `internal/apps/update.sh`.
