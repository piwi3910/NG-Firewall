# Certificates

All certificates of the firewall are in one list. Each service chooses the one it needs, so a website, the VPN
and the web interface can each have their own. The list tells where each one is used, when it ends and how it
renews.

| Where it comes from | Who trusts it | Renewal |
| --- | --- | --- |
| [Let's Encrypt](#from-lets-encrypt) or [another ACME authority](#other-acme-authorities) | Every browser | By itself |
| [An authority of this firewall](#an-authority-of-your-own) | Devices on which you installed one file | By itself |
| [A file that you have](#a-certificate-that-you-have) | Depends on who made it | You, after a reminder |
| [The authority of your company](#a-signing-request-for-your-company) | The devices of your company | You, after a reminder |
| Self-signed | Nobody, so every device warns. For tests | By itself |

## Which service uses which

=== "Web interface"

    Each service has a menu **Certificate** in its own settings, which can also add a new one. Under
    **Policies and objects › Certificates**, the column **Used in** leads there.

    ![The certificate of the web interface](images/gui/certificates/system~firewall.png)

=== "Command line"

    ```
    fw# set authority inside type own
    fw# set certificate firewall domain fw.home.arpa domain 192.168.1.1 challenge own-authority authority inside
    fw# set certificate wifi domain wifi.home.arpa challenge own-authority authority inside
    fw# set system certificate firewall
    fw# set radius certificate wifi
    fw# commit
    fw> show certificates
    ```

| Service | Setting | Without a choice |
| --- | --- | --- |
| [Websites and other servers](published-services.md) | `send-to certificate` of the policy | Needs one |
| Web interface | `system certificate` | Self-made, browsers warn |
| [IPsec VPN for users](vpn.md) | `interface <name> ipsec certificate` | Made by the firewall, devices must install its authority |
| [802.1X accounts](wifi-accounts.md) | `radius certificate` | The same |
| [SSL inspection](decryption.md) | `decryption authority`, an own authority | An authority that the firewall makes |
| [Guest access](guest-wifi.md) | `guest-access certificate` | No encryption |
| [Time server](time.md) | `ntp certificate` | No encryption |

Those that the firewall made for its services are under **Self-signed**, and below the list of
`show certificates`.

## From Let's Encrypt

For names on the internet. Every browser trusts it, and it costs nothing.

=== "Web interface"

    **Policies and objects › Certificates**: **Add certificate**. It asks for the names, how to prove that they are
    yours, and what that way needs. The first time, you also accept the terms of the authority.

    ![Adding a certificate](images/gui/certificates/certificates!add-certificate.png)

    ![The certificates with their state](images/gui/certificates/certificates.png)

    A new account at a DNS provider can be entered there too. It is then in the list **DNS provider accounts**, for
    the next certificate.

    ![An account at Route 53](images/gui/certificates/certificates+aws.png)

=== "Command line"

    ```
    fw# set acme email me@example.com accept-terms
    fw# set dns-account cloud provider cloudflare token "the API token"
    fw# set dns-account aws provider route53 setting aws-access-key-id value AKIAEXAMPLE
    fw# set dns-account aws setting aws-secret-access-key secret "the secret key"
    fw# set certificate home domain *.home.example.com challenge dns dns-account aws
    fw# set certificate shop domain shop.example.com challenge http zone outside
    fw# set certificate photos domain photos.example.com challenge tls-alpn zone outside
    ```

| Way to prove a name | What happens | Needs |
| --- | --- | --- |
| DNS record, `dns` | The firewall adds a record at your DNS provider and removes it afterwards | An account there. No open port. Names with `*` always need this way |
| Port 80, `http` | The authority connects to the firewall | The name leads to its internet address already |
| Port 443, `tls-alpn` | The same, where port 80 is blocked | The same. Published services on port 443 keep working meanwhile |

`show certificates` tells when each ends and what went wrong. `renew certificate shop` asks again now.
Until a certificate arrives, a self-made one stands in.

## DNS providers

There are over 200, among them Cloudflare, Amazon Route 53, Azure, Google Cloud, OVH, GoDaddy, Namecheap,
Hetzner and your own servers with RFC 2136. The list tells what each of them needs:

```
fw> show dns-providers
fw> show dns-providers route53
```

Give the firewall an account that may change only the records of this domain, if the provider has such
accounts. Passwords and keys are stored encrypted, and only the small program that adds the record gets
them.

For a provider that is not in the list, use `acmedns` or `httpreq` with a server of your own.

## Other ACME authorities

=== "Web interface"

    **Policies and objects › Certificates**, part **More CAs**: **Add authority**, and choose **A service with ACME**.
    ZeroSSL, Google Trust Services and others are in the list, and **Custom ACME server**
    takes any address. A certificate then has a menu **Certificate authority (CA)**.

    To have all certificates requested elsewhere, change the **Default CA** instead.

    ![An account at ZeroSSL](images/gui/certificates/certificates+zerossl.png)

=== "Command line"

    ```
    fw# set authority zerossl type acme directory https://acme.zerossl.com/v2/DV90 accept-terms
    fw# set authority zerossl external-key-id "the key ID" external-key "the key"
    fw# set certificate blog domain blog.example.com challenge dns dns-account cloud authority zerossl
    ```

    The settings under `acme` are for certificates that name no authority. `set acme directory` changes them.

Many authorities other than Let's Encrypt give you a key ID and a key in your account there.

Some settings are rarely needed: `key-type` for devices that want an RSA key, `profile` where the authority
offers several kinds, such as `shortlived` at Let's Encrypt, which IP addresses need, and `preferred-chain`.

If somebody else may have the private key, `revoke certificate blog` or the button **Revoke** tells the
authority, and the firewall requests a new one. This cannot be undone.

## An authority of your own

For names and addresses that only exist in your network, such as `nas.home.arpa` or `192.168.1.5`. Devices
trust all its certificates after you installed one file on them.

=== "Web interface"

    **Add certificate**, then **Internal CA**. The first time, this also makes the authority. Open it under **More CAs** for the files for your devices.

    ![The authority with the files for devices](images/gui/certificates/certificates=inside.png)

=== "Command line"

    ```
    fw# set authority inside type own
    fw# set certificate nas domain nas.home.arpa domain 192.168.1.5 challenge own-authority authority inside
    fw# show authorities
    fw# show authority-certificate inside
    ```

[Install the file](decryption.md#install-the-certificate) the same way as that for SSL inspection. An authority is good for ten years. Its private key is in the
configuration, encrypted, so backups and the other member of a cluster have it too.

The authority can also make **client certificates** for devices, for websites that
[ask visitors for one](published-services.md#tls). In the web interface, open the authority: **Client certificate for a
device (mTLS)** downloads a `.p12` file. On the command line, `client-certificate inside laptop-anna laptop-anna.p12`
writes it. It is valid for 397 days, and the firewall keeps no copy.

Your company can also give the firewall an authority below its own: enter its certificate and key under **More
settings**, or as `chain` and `key`. Devices that trust the company then need nothing.

## A certificate that you have

=== "Web interface"

    **Add certificate**, then **Import certificate**. Choose the file with the certificate and the file
    with its key, or one `.pfx` or `.p12` file with its password.

    ![Uploading a certificate](images/gui/certificates/_upload.png)

=== "Command line"

    Files with several lines are easier in the web interface. In the
    [configuration file](configuration.md), `\n` stands for the end of a line:

    ```
    set certificate office challenge upload chain "-----BEGIN CERTIFICATE-----\n..." key "-----BEGIN PRIVATE KEY-----\n..."
    ```

The firewall checks that the key belongs to the certificate, and sorts the certificates of the issuers. It
cannot renew an uploaded certificate, so it [reports](monitoring.md) 30, 7 and 1 days before the end that a
new one is needed.

### From a file

`certificate-import` reads a `.pfx` or `.p12` file, as Windows makes them, or one with PEM text. It asks for the password
of the file, and puts the certificate and its key in the draft:

```
fw# certificate-import office office.pfx
fw# commit
```

## A signing request for your company

The firewall makes the private key, which never leaves it, and a signing request. Your company makes the
certificate from that.

=== "Web interface"

    1. **Add certificate**, then **Create CSR for an external CA**.
    2. Click **Download CSR** in the list, and send them the file.
    3. Edit the certificate, and choose the file that they send back as **Signed certificate (PEM)**.

    ![Asking the authority of your company](images/gui/certificates/_request.png)

=== "Command line"

    ```
    fw# set certificate office domain office.example.com challenge request
    fw# show signing-request office
    ```

    Then `set certificate office chain` with their answer, as for a certificate that you have.

Until the answer is there, services that need this certificate show a self-made one.

## DNS provider with RFC 2136

With a DNS server of your own that takes dynamic updates, such as BIND, the DNS account has a TSIG key. `key-name` is its
name, and `key-algorithm` is `hmac-sha256` unless set, or `hmac-sha512`.

## Limits

- Names with `*` need a DNS record when an ACME authority issues them. It allows no other way.
- A key with a password works in a `.pfx` file, not as text.
- Windows as a VPN client needs a certificate with an RSA key, `key-type rsa2048`.
- An own authority has no list of revoked certificates. To stop trusting one, delete the authority and make a new one.
- Servers behind the proxy that use a certificate of an own authority need `server-tls no-verify`.
