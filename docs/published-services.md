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

## Limits

- No HTTP/3 to visitors. Browsers use HTTP/2.
- Servers see the address of the firewall. For `http` and `https` the address of the visitor is in the
  header `X-Forwarded-For`.
- In a cluster, connections through a service start again after a failover.
