# Published services and certificates

The firewall can offer servers inside to the internet or to other zones, through a reverse proxy and
load balancer. It shows the certificate, chooses a server by host name, checks whether the servers
work, and can [look for attacks](web-firewall.md). It runs only while a policy sends traffic to a server pool.

## A certificate

Certificates come from Let's Encrypt, or from another authority with ACME, and are renewed by
themselves. There are two ways to prove that a name is yours:

=== "Web interface"

    1. **Publishing › Certificates**, part **Certificate authority**: enter your mail address and accept the terms. **Save to draft**.
    2. For the way with DNS, **Add DNS account**.
    3. **Add certificate**.

    ![A certificate through port 80](images/gui/published-services/certificates+shop.png)

    ![A certificate with a DNS record](images/gui/published-services/certificates+home.png)

=== "Command line"

    ```
    fw# set acme email me@example.com accept-terms
    fw# set certificate shop domain shop.example.com challenge http zone outside
    fw# set dns-account dns1 provider cloudflare token "the API token"
    fw# set certificate home domain *.home.example.com challenge dns dns-account dns1
    ```

- **http**: the authority connects to port 80 of the firewall, so the name must lead to its internet
  address already.
- **dns**: the firewall adds a record at your DNS provider. It needs no open port, and names with `*`
  need it. It knows Cloudflare, DigitalOcean, Duck DNS, Gandi, Hetzner, and your own servers with
  RFC 2136.

`show certificates` tells when each ends and what went wrong. `renew certificate shop` asks again now.
Until a certificate arrives, a self-made one stands in.

The web interface itself can use one too: `set system certificate home`.

## A website

One policy says who may come in, and which servers get the requests. The servers are in a pool:

=== "Web interface"

    1. **Publishing › Server pools**: **Add server pool** with your servers.
    2. **Firewall › Policies**: **Add policy** from `outside` with the service `https`, and add the part **Send to servers** with the pool, the certificate and the host name.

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

    **Publishing › Server pools**: edit the pool. Add the servers, and choose how to **Share the work** and the **Health check**.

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

- Your own certificates cannot be uploaded yet, only requested.
- No HTTP/3 to visitors. Browsers use HTTP/2.
- Servers see the address of the firewall. For `http` and `https` the address of the visitor is in the
  header `X-Forwarded-For`.
- In a cluster, connections through a service start again after a failover.
