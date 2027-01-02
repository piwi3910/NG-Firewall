# SSL inspection

<!-- pictures: set interface eth0 mode static address 198.51.100.10/24; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set route 0.0.0.0/0 gateway 198.51.100.1 -->

Other names for this are SSL interception, TLS decryption, HTTPS inspection and deep
inspection. Most traffic is encrypted with TLS, which used to be called SSL. The firewall
sees where such a connection goes, but not what is in it. There are three ways to look
closer, and each policy has its own:

| Way | What happens | What devices need | What it finds |
| --- | --- | --- | --- |
| **Certificate inspection** (`check`) | The firewall looks at the certificate of the server. The connection stays closed | Nothing | Sites whose certificate is fake, expired or for another name |
| **Full SSL inspection** (`open`) | The firewall opens the connection, [intrusion prevention](intrusion-prevention.md) or [malware scanning](malware-scanning.md) reads it, and it goes on encrypted | The certificate of the firewall | Attacks and malware inside connections |
| **Inbound** (`own-servers`) | The same for connections to your own servers, with their own certificate | Nothing | Attacks on your servers |

Start with checking certificates. It breaks next to nothing, and needs no work on devices.

Traffic is inspected on its way, so devices need no settings for it. It works the same for devices that use the [proxy](proxy.md).

## Check certificates only

=== "Web interface"

    1. **Protection › SSL inspection**: choose **Certificate inspection**. The policies to the internet follow. Change single ones under **Policies**.
    2. Commit.

    ![Certificates are checked](images/gui/decryption/decryption.png)

=== "Command line"

    ```
    fw# set decryption enabled
    fw# set policy inside-to-internet tls check
    fw# commit
    ```

A connection to a server with a bad certificate ends at once, and the [log](monitoring.md) says why.
This also protects apps and devices that do not check certificates themselves. To let one
through all the same, add it as a site to **Exclusions**.

## Open connections

The firewall steps in between. It answers the device in place of the site, reads what passes,
and makes its own encrypted connection to the site. So the device sees a certificate that
this firewall made, instead of the one of the site. It has to trust the firewall for that. Prepare the devices
first, because a device without the certificate shows a warning for every site.

=== "Web interface"

    1. **Protection › SSL inspection**: click **Create certificate**.
    2. Open the address that step 2 shows on each device, such as `https://192.168.1.1:4443/certificate`. Follow the steps for the device, and click **Test this browser** at the end.
    3. Turn on [intrusion prevention](intrusion-prevention.md) or [malware scanning](malware-scanning.md), which read what is opened.
    4. Choose **Full SSL inspection**, and commit.

    ![What to do before connections are opened](images/gui/decryption/decryption~setup-for-full-ssl-inspection.png)

=== "Command line"

    ```
    fw> make decryption-certificate
    fw# set ips enabled
    fw# set decryption enabled
    fw# set policy inside-to-internet ips detect
    fw# set policy inside-to-internet tls open
    fw# commit
    fw> show decryption
    ```

Try it with one device first: add a policy for only that device before the others, and
open just that one.

### Install the certificate

The page `/certificate` of the firewall has the file and the steps for the device that opens
it. It needs no sign-in, but the [zone](policies.md) of the device must have the access `https`.

| Device | Steps |
| --- | --- |
| Windows | Open the `.crt` file, **Install Certificate**, **Local Machine**, and place it in **Trusted Root Certification Authorities** |
| Mac | Open the `.crt` file, then double-click it in Keychain Access and choose **Always Trust** under **Trust** |
| iPhone, iPad | Install the profile under **Settings › Profile Downloaded**, then switch it on under **General › About › Certificate Trust Settings** |
| Android | Search the settings for **CA certificate** and pick the `.crt` file. Browsers use it, most other apps do not |
| Linux | Save the `.pem` file as `/usr/local/share/ca-certificates/kuvryn-guard.crt` and run `update-ca-certificates` |
| Firefox | It can use the certificates of the system. Otherwise import the `.pem` file under **View Certificates › Authorities** |

The private key never leaves the firewall and is not part of the configuration, so a new
installation has a new certificate. If your devices trust an authority of your company already, let it sign
instead: add it under [Certificates](certificates.md#an-authority-of-your-own), and choose it with
`set decryption authority company` or under **Settings** on the page. Whoever controls the firewall can read what is
opened, so tell the people on your network.

### What stays closed

- Sites and devices under **Exclusions**: `set decryption except-host example.com` and
  `except-address <object>`, for example for a television. `except-host` also takes [domain lists](domain-lists.md).
- Services known to refuse it, and sites with an extended validation certificate, as many banks
  have, unless `decrypt-all` is set.
- An app that only accepts its own certificate fails once, and is then left alone for a day.
  `set decryption on-failure deny` stops such connections instead.
- Guests, when you choose the way for all policies at once.

## Open connections to your own servers

<!-- pictures: set address mail value 192.168.1.25; set policy internet-to-mail from outside service smtps action allow ips block tls own-servers send-to address mail -->

Visitors from the internet need no certificate, because the firewall shows them the one of the
server. For websites, [publish the service](published-services.md) instead: that also has a web
application firewall. For other servers behind a port forward:

=== "Web interface"

    1. **Policies and objects › Certificates**: add the certificate of the server with **Import certificate**, and choose the files of the certificate and its private key.
    2. **Protection › SSL inspection**: under **Policies**, choose **Inbound** for the policy that lets visitors in.
    3. Commit.

    ![The choice for the policy that lets visitors in](images/gui/decryption/decryption~policies.png)

=== "Command line"

    Put the certificate and the key on one line each, for example with `tr -d '\n' < server.pem`.

    ```
    set certificate mail challenge upload chain "-----BEGIN CERTIFICATE-----..." key "-----BEGIN PRIVATE KEY-----..."
    set policy internet-to-mail ips block
    set policy internet-to-mail tls own-servers
    ```

The firewall takes the same certificate that the server shows, or another one of yours for the same
name, such as one that it [requests itself](certificates.md). When it has none, the connection stays closed
and the log says so. Replace your own certificate here too when you renew it on the server. The server sees the
address of the visitor, as without inspection, and has to send its answers through the firewall.

The policy cannot name apps, and has to come before policies between the same zones that do.

## Only some services

Two settings of a policy open connections to a few services, and leave all others as `tls` says. They need the
certificate on the devices, but no intrusion prevention: requests to AI services through the
[AI gateway](ai-gateway.md#programs-that-you-dont-set-up), and [tenant restrictions](company-accounts.md).

## The certificate on the command line

`show decryption-certificate` tells the name and fingerprint of the certificate that devices have to trust. With `pem` or
`mobileconfig` it prints the file for Linux and Firefox, or the profile for iPhone and iPad:

```
fw> show decryption-certificate
fw> show decryption-certificate pem
fw> show decryption-certificate mobileconfig
fw> clear decryption
```

`clear decryption` forgets which servers and apps refused decryption, so it is tried again.

## Good to know

- `tls` in a policy needs `set decryption enabled`. `set decryption port` changes the ports, which
  are 443 and 8443. It also takes [services](policies.md#services) with TCP ports, such as `https`.
- QUIC is refused on policies that open or check, or that have one of these two settings, so browsers use TCP.
- A policy can name apps and open connections, for example only of social media. Where the app
  decides, connections to the encrypted ports go through the proxy, which reads the
  app from their first data and follows the policy for it.
- The log names the server and says whether a connection was opened or checked, and why not.
- A site whose own certificate is not in order gives the same warning as before when it is opened.
- When a server forgets to send a part of its certificates, nobody can tell whether it is
  trusted. Its connections pass unless `on-failure` is `deny`, and the log says so.
- The result of a check counts for ten minutes.
- Earlier versions wrote `decrypt` for `tls open`. It still works.

Zones with interfaces in a VRF cannot be opened or checked yet. Port forwards are only opened with
`own-servers`. The way out of a policy applies to these connections too. Servers on the internet see the
address of the firewall, and a change of the sender with a `from` zone does not apply. A
connection to an exception is recognised by the name that the client asks for,
which a malicious program can make up.
