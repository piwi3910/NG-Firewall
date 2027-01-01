# Published services and certificates

The firewall can offer servers inside to the internet or to other zones, through a reverse proxy and
load balancer. It shows the certificate, chooses a server by host name, checks whether the servers
work, and can [look for attacks](web-firewall.md). It runs only while a policy sends traffic to a server pool.

## A certificate

Certificates come from Let's Encrypt, which is ready to use, and are renewed by themselves. You can also
choose [another authority](#another-authority) or [upload your own](#your-own-certificate).

=== "Web interface"

    **Policies and objects › Certificates**: **Add certificate**. It asks for the names, how to prove that they are
    yours, and what that way needs. The first time, you also accept the terms of the authority.

    ![Adding a certificate](images/gui/published-services/certificates!add-certificate.png)

    ![The certificates with their state](images/gui/published-services/certificates.png)

    A new account at a DNS provider can be entered there too. It is then in the list **DNS accounts**, for
    the next certificate.

    ![An account at Route 53](images/gui/published-services/certificates+aws.png)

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

The web interface itself can use one too: `set system certificate home`.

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

## Another authority

=== "Web interface"

    **Policies and objects › Certificates**, part **Certificate authority**: **Change**. ZeroSSL, Google Trust Services
    and others are in the list, and **Another one, or your own** takes any address with ACME.

=== "Command line"

    ```
    fw# set acme directory https://ca.example.com/acme/directory
    fw# set acme external-key-id "the key ID" external-key "the key"
    ```

Many authorities other than Let's Encrypt give you a key ID and a key in your account there.

## Your own certificate

=== "Web interface"

    **Add certificate**, then **Upload one that you have**. Choose the file with the certificate and the file
    with its key.

=== "Command line"

    Files with several lines are easier in the web interface. In the
    [configuration file](configuration.md), `\n` stands for the end of a line:

    ```
    set certificate office challenge upload chain "-----BEGIN CERTIFICATE-----\n..." key "-----BEGIN PRIVATE KEY-----\n..."
    ```

The firewall checks that the key belongs to the certificate, and sorts the certificates of the issuers. It
cannot renew an uploaded certificate, so it [reports](monitoring.md) 30, 7 and 1 days before the end that a
new one is needed.

## A website

One policy says who may come in, and which servers get the requests. The servers are in a pool:

=== "Web interface"

    1. **Policies and objects › Server pools**: **Add server pool** with your servers.
    2. **Policies and objects › Policies**: **Add policy** from `outside` with the service `https`, and add the part **Send to servers** with the pool, the certificate and the host name.

    ![The servers](images/gui/published-services/server-pools+shop.png)

    ![The policy for the website](images/gui/published-services/policies+shop.png)

=== "Command line"

    ```
    fw# set server-pool shop server web1 address 192.168.1.10 port 8080
    fw# set policy shop from outside service https action allow send-to pool shop mode https certificate shop host-name shop.example.com redirect-http
    fw# commit
    fw> show published-services
    ```

The policy can narrow who may come in, such as with `source` or `during`, and look for attacks with
`web-firewall`. Several policies can share port 443 when they have different host names or paths. To offer a
website inside as well, add a policy from that zone with the same pool.

| `mode` | What it does |
| --- | --- |
| `https`, `http` | Looks at each request. Host names, paths, cookies and the web application firewall |
| `tls` | Removes the encryption from any other protocol |
| `tls-passthrough` | Chooses by host name and leaves the encryption to the server |
| `tcp` | Forwards everything |

## Several servers

=== "Web interface"

    **Policies and objects › Server pools**: edit the pool. Add the servers, and choose how to **Share the work** and the **Health check**.

    ![A pool with three servers](images/gui/published-services/server-pools=shop.png)

=== "Command line"

    ```
    fw# set server-pool shop server web2 address 192.168.1.11 port 8080 weight 50
    fw# set server-pool shop server spare address 192.168.1.12 port 8080 backup
    fw# set server-pool shop balance least-connections health-path /health sticky
    ```

A server that fails its check gets no visitors until it works again. `sticky` keeps a visitor on one
server with a cookie, `balance source` does it by address.

## Limits

- The key of an uploaded certificate must have no password.
- Names with `*` need a DNS record. Let's Encrypt allows no other way.
- No HTTP/3 to visitors. Browsers use HTTP/2.
- Servers see the address of the firewall. For `http` and `https` the address of the visitor is in the
  header `X-Forwarded-For`.
- In a cluster, connections through a service start again after a failover.
