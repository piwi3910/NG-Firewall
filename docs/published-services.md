# Published services

The firewall can offer servers inside to the internet or to other zones, through a reverse proxy and
load balancer. It shows a [certificate](certificates.md), chooses a server by host name, checks whether the servers
work, and can [look for attacks](web-firewall.md). It runs only while a policy sends traffic to a load balancer.

In the web interface, a policy has a part for each: **Load balancer** shares any connections among servers, **Reverse proxy**
does it for websites, and **Web application firewall (WAF)** looks for attacks in their requests. What several policies can share is
defined under **Policies and objects**: **Load balancer** has the groups of servers, **WAF profiles** how strict to look. **Reverse proxy**
has the settings of websites. It also lists all policies with a website, so a change in one place is a change in both.

## A website

You need a [certificate](certificates.md) for its name. Then one policy says who may come in, and which servers get the requests. The servers are in a load balancer, called `server-pool` on the command line:

=== "Web interface"

    1. **Policies and objects › Reverse proxy**: **Add website**. Or add the part **Reverse proxy** to any policy that allows traffic.
    2. Choose the zone of the visitors, such as `outside`, the load balancer with the servers, the certificate and the host name. The menus of the load balancer and the certificate can also add a new one.
    3. The web firewall starts with only writing attacks to the log.

    ![The website](images/gui/published-services/reverse-proxy+shop.png)

    The list then shows whether the servers work, and turns the web firewall off and on:

    ![All websites with their servers, certificate and web firewall](images/gui/published-services/reverse-proxy.png)

=== "Command line"

    ```
    fw# set acme accept-terms
    fw# set certificate shop domain shop.example.com challenge http zone outside
    fw# set server-pool shop server web1 address 192.168.1.10 port 8080
    fw# set policy shop from outside service https action allow send-to pool shop mode https certificate shop host-name shop.example.com redirect-http
    fw# set policy shop web-firewall mode detect
    fw# commit
    fw> show published-services
    ```

The policy can narrow who may come in, such as with `source` or `during`, and look for attacks with
`web-firewall`. Several policies can share port 443 when they have different host names or paths. To offer a
website inside as well, add a policy from that zone with the same load balancer.

Load balancers, reverse proxies, the [SSL VPN portal](ssl-vpn.md), and certificate challenges can all
use ports 80 and 443 of one address. The web interface and its API have [a port of their own](install.md#port-of-the-web-interface-and-api), 4443:

- Each zone has listeners of its own. Websites, the portal and TLS passthrough share port 443 by host name.
  A load balancer in mode `tcp` or `tls` needs a port and address to itself. A commit refuses what does not fit together.
- The web interface and its API answer only in zones with the access `https` or a policy to the firewall. There, port 443
  redirects to them until you publish something on it. Then `https://` and the address of the firewall show what
  you published, and the web interface is at port 4443 only. API clients, Prometheus and the Kubernetes
  operator with an address without the port then stop, so change that first.
- Leave that access off for the internet, and use a [VPN](vpn.md) to manage the firewall from outside.
- A commit refuses a published service or a port forward that would take the port of the web interface.

| `mode` | What it does |
| --- | --- |
| `https`, `http` | Looks at each request. Host names, paths, cookies and the web application firewall |
| `tls` | Removes the encryption from any other protocol |
| `tls-passthrough` | Chooses by host name and leaves the encryption to the server |
| `tcp` | Forwards everything |

## One website, several policies

Put the settings of a website into a reverse proxy when several policies use them, such as one for visitors from
the internet and one for devices inside. A policy then only says who may come in:

=== "Web interface"

    1. **Policies and objects › Reverse proxy**: **Add reverse proxy**, with the load balancer, the certificate and the host names.
    2. In each policy, add **Reverse proxy** and choose it there. That menu can also add a new one.

    ![A reverse proxy for several policies](images/gui/published-services/reverse-proxy=wiki.png)

=== "Command line"

    ```
    fw# set certificate wiki domain wiki.example.com challenge http zone outside
    fw# set server-pool wiki server web1 address 192.168.1.20 port 8080
    fw# set reverse-proxy wiki pool wiki certificate wiki host-name wiki.example.com redirect-http
    fw# set policy wiki-outside from outside service https action allow send-to reverse-proxy wiki
    fw# set policy wiki-inside from inside service https action allow send-to reverse-proxy wiki
    ```

The web firewall and the sign-in belong to each policy, so they can differ. A policy that names a reverse proxy has no
settings of its own below `send-to`.

A reverse proxy has more than a policy can say by itself. The sections below show it, each on a tab of its dialog.

## Routes

Routes send some of the requests elsewhere. The first one that matches counts, and all other requests go to the load
balancer of the reverse proxy.

=== "Web interface"

    **Policies and objects › Reverse proxy**: open the reverse proxy, tab **Routes**, **Add route**.

    ![The routes of a website](images/gui/published-services/reverse-proxy=site--tab-routes.png)

=== "Command line"

    ```
    fw# set certificate www domain www.example.com domain example.com challenge http zone outside
    fw# set server-pool site server web1 address 192.168.1.20 port 8080
    fw# set server-pool api server api1 address 192.168.1.30 port 3000
    fw# set server-pool site-next server web2 address 192.168.1.21 port 8080
    fw# set reverse-proxy site pool site host-name www.example.com host-name example.com redirect-http
    fw# set reverse-proxy site route apex host-name example.com action redirect location https://www.example.com{uri} status 301
    fw# set reverse-proxy site route api path /api pool api rewrite /
    fw# set reverse-proxy site route users match regex path "^/user/([0-9]+)$" rewrite "/profile/\\1"
    fw# set reverse-proxy site route canary percent 10 pool site-next
    fw# set policy site from outside service https action allow send-to reverse-proxy site
    ```

| Matches on | Actions |
| --- | --- |
| Host name, path (prefix, exact or regular expression), method, header, query parameter, source address, share of the requests | `proxy` to a load balancer, with another path or `host-header`. `redirect` to an address. `respond` with a status and a text, such as for maintenance |

The text of `respond` is `text/plain`. For a page, set the `content-type`:

```
fw# set reverse-proxy site route closed path /shop action respond status 503 content-type text/html text "<h1>Back at 9:00</h1>"
```

With a prefix, the rewrite also corrects the redirects and cookies of the servers, and they learn the prefix from the
header `X-Forwarded-Prefix`.

## TLS

The firewall decrypts HTTPS (TLS offload), and encrypts it again when the load balancer has `server-tls`. It chooses the
certificate by the host name that the browser asks for (SNI).

=== "Web interface"

    Leave **Certificate** at **Automatic (SNI)**, or choose one. The tab **TLS** has the rest.

    ![TLS settings with client certificates](images/gui/published-services/reverse-proxy=admin--tab-tls.png)

=== "Command line"

    ```
    fw# set certificate admin domain admin.example.com challenge http zone outside
    fw# set authority devices type own
    fw# set server-pool admin server web1 address 192.168.1.40 port 8443
    fw# set server-pool admin server-tls no-verify
    fw# set reverse-proxy admin pool admin host-name admin.example.com http3
    fw# set reverse-proxy admin tls minimum 1.3 hsts-days 365 hsts-subdomains
    fw# set reverse-proxy admin tls client-certificates required client-authority devices
    fw# set policy admin from outside service https action allow send-to reverse-proxy admin
    ```

- Without `certificate`, a host name gets the certificate that fits it. `more-certificates` adds others, such as one with an RSA key for old devices.
- `client-certificates required` lets in only devices with a certificate (mutual TLS). [An own authority](certificates.md#an-authority-of-your-own) makes them, or enter those of your company in `client-authority-certificates`.
- `tls hsts-days` lets browsers use only HTTPS for the host name, and `hsts-subdomains` for all names below it. `hsts-preload` allows entry in the list that browsers ship with. It needs 365 days and `hsts-subdomains`, and removal from that list takes months.
- `http3` also offers HTTP/3 over UDP, on the same port.
- `mode tls-passthrough` chooses by SNI and leaves the encryption to the servers. It can share port 443 with websites that are decrypted here. Without decryption there are no routes, headers or web firewall:

```
fw# set server-pool vault server vault1 address 192.168.1.50 port 443
fw# set reverse-proxy vault pool vault mode tls-passthrough host-name vault.example.com
fw# set policy vault from outside service https action allow send-to reverse-proxy vault
```

## Headers, limits and cache

=== "Web interface"

    The tabs **Headers**, **Access** and **Performance** of the reverse proxy.

    ![Headers for the servers and the browsers](images/gui/published-services/reverse-proxy=blog--tab-headers.png)

    ![Limits, and the address of the client behind Cloudflare](images/gui/published-services/reverse-proxy=blog--tab-access.png)

=== "Command line"

    ```
    fw# set certificate blog domain blog.example.com challenge http zone outside
    fw# set server-pool blog server web1 address 192.168.1.60 port 8080
    fw# set reverse-proxy blog pool blog host-name blog.example.com
    fw# set reverse-proxy blog request-header X-Client value "{client}"
    fw# set reverse-proxy blog response-header Server
    fw# set reverse-proxy blog security-headers compression cache-megabytes 64 cache-seconds 300
    fw# set reverse-proxy blog limits requests 100 seconds 10 body-kilobytes 20480
    fw# set reverse-proxy blog route login path /login limits requests 5 seconds 60
    fw# set address cloudflare type static value 173.245.48.0/20 value 103.21.244.0/22
    fw# set reverse-proxy blog visitor-address from cf-connecting-ip trusted cloudflare
    fw# set reverse-proxy wiki account anna password "a long password"
    fw# set policy blog from outside service https action allow send-to reverse-proxy blog
    ```

- A header without a value is removed. `{client}`, `{host}`, `{path}`, `{uri}`, `{scheme}` and `{certificate}` stand for those of the request.
- More requests than the limit get the status 429, larger uploads 413. With a limit for uploads, one that does not say its size gets 411.
- The cache keeps only what the servers allow, and does not go together with `account`, the names and passwords for basic authentication.
- `visitor-address` is for a proxy in front of the firewall. Logs, limits and the web firewall then count the real client. Only the trusted proxies are believed. `from proxy-protocol` reads the PROXY protocol instead of a header.

## Several servers

=== "Web interface"

    **Policies and objects › Load balancer**: edit the load balancer. Add the servers, and choose how to **Share the work** and the **Health check**.

    ![A load balancer with three servers](images/gui/published-services/server-pools=shop.png)

=== "Command line"

    ```
    fw# set server-pool shop server web2 address 192.168.1.11 port 8080 weight 50
    fw# set server-pool shop server spare address 192.168.1.12 port 8080 backup
    fw# set server-pool shop balance least-connections health-path /health sticky
    ```

A server that fails its check gets no visitors until it works again. `sticky` keeps a visitor on one
server with a cookie, `balance source` does it by address.

Instead of a list, the servers can be the pods of a [Kubernetes service](kubernetes.md#services-behind-a-load-balancer) or a
[container on the firewall](kubernetes.md#containers-on-the-firewall), and Ingresses of a cluster can
[become websites](kubernetes.md#ingresses-as-websites).

## Health checks

`health-seconds` of a server pool is the time between two health checks, 5 seconds unless set.

## Limits

- No Brotli, no mirroring of requests, and no static files or FastCGI. Use a web server behind the firewall for those.
- Each load balancer has a cache of its own, in memory. Answers above 8 MB are not kept.
- `http3` and `visitor-address from proxy-protocol` count for all websites on the same address and port.
- Servers see the address of the firewall. For `http` and `https` the address of the visitor is in the
  header `X-Forwarded-For`.
- In a cluster, connections through a service start again after a failover.
