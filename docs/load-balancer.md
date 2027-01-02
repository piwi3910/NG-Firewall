# Load balancer

A load balancer shares traffic among servers and checks which of them work. It runs on HAProxy. A
[policy](policies.md) or a [reverse proxy](published-services.md) sends traffic to it, for websites and for any
other TCP service.

## Share traffic among servers

=== "Web interface"

    1. **Policies and objects › Load balancer › Load balancers**: **Add load balancer**. Add the backend servers and choose the **Load balancing algorithm**.
    2. Under **Health checks**, choose how to check the servers.
    3. **Policies and objects › Policies**: add a policy with the part **Load balancer**, or a website with the part **Reverse proxy**.

    ![A load balancer with several servers](images/gui/load-balancer/server-pools=shop.png)

=== "Command line"

    ```
    fw# set acme accept-terms
    fw# set certificate shop domain shop.example.com challenge http zone outside
    fw# set server-pool shop server web1 address 192.168.1.10 port 8080 max-connections 200
    fw# set server-pool shop server web2 address 192.168.1.11 port 8080 max-connections 200
    fw# set server-pool shop server web3 address 192.168.1.12 port 8080 weight 2
    fw# set server-pool shop server spare address 192.168.1.13 port 8080 backup
    fw# set server-pool shop balance least-connections persistence cookie
    fw# set server-pool shop health-path /health health-status 200 health-seconds 3
    fw# set policy shop from outside service https action allow send-to pool shop mode https certificate shop host-name shop.example.com
    ```

On the command line a load balancer is called `server-pool`. A server is an IP address, a host name or an address
object. An object stands for all its addresses, and `instances` lets a host name stand for all addresses that DNS has for it.

| `balance` | In the web interface | Chooses |
| --- | --- | --- |
| `round-robin` | Round robin | Each in turn, by weight |
| `least-connections` | Least connections | The server with the fewest connections |
| `random` | Random (power of two choices) | The less busy of two random servers |
| `first` | First available | The first server until it has its `max-connections`, then the next |
| `source` | Source IP hash | The same server for the same address |
| `path` | URI hash | The same server for the same path, such as for caches |
| `parameter`, `header` | URL parameter hash, Header hash | The same server for the same value. `balance-by` has the name |

With `max-connections`, visitors wait in a queue while all servers are full. Of several `backup` servers only the first one works, unless
`all-backups` is set.

## Session persistence

=== "Web interface"

    **Policies and objects › Load balancer › Load balancers**: edit it and choose the **Session persistence**.

=== "Command line"

    ```
    fw# set server-pool intranet server app1 address 192.168.1.20 port 8080
    fw# set server-pool intranet server app2 address 192.168.1.21 port 8080
    fw# set server-pool intranet persistence application-cookie persistence-name JSESSIONID persistence-minutes 60
    ```

| `persistence` | Recognises a visitor by |
| --- | --- |
| `cookie` | A cookie that the firewall adds |
| `application-cookie` | A cookie of the application, such as `JSESSIONID` |
| `header` | A header of the request |
| `source` | The address, also for TCP |

`sticky` is the older setting for `persistence cookie`, and still works.

What the firewall remembers survives a commit, and not a restart or a failover in a cluster. A cookie of the firewall survives those too.

## Health checks

=== "Web interface"

    ![The health checks](images/gui/load-balancer/_health.png)

=== "Command line"

    ```
    fw# set server-pool app server app1 address 192.168.1.20 port 8080
    fw# set server-pool app health-type http health-path /ready health-method HEAD health-host app.example.com
    fw# set server-pool app health-port 8081 health-timeout 2
    fw# set server-pool db server db1 address 192.168.1.40 port 5432
    fw# set server-pool db server db2 address 192.168.1.41 port 5432 backup
    fw# set server-pool db health-type postgresql health-user haproxy health-fall 2 close-when-down
    ```

<!-- pictures: set server-pool shop server web1 address 192.168.1.10 port 8080; set server-pool shop health-path /health health-status 200 health-seconds 3 -->

| Setting | What it does |
| --- | --- |
| `health-type` | `tcp`, `http`, `tls`, `smtp`, `mysql`, `postgresql`, `redis`, `ldap` or `none` |
| `health-method`, `health-host` | The method and the Host header of an `http` check |
| `health-status`, `health-text` | What an `http` check must answer |
| `health-port`, `health-timeout` | Another port for the checks, and the seconds a server has to answer |
| `health-fall`, `health-rise` | Checks in a row until a server is down, and up again |
| `passive-checks` | Errors with real traffic take a server out too |
| `agent-port` | Asks a HAProxy agent on the server how busy it is |
| `slow-start` | A server that is back gets its share little by little |
| `close-when-down` | Ends connections to a server that goes down, so that clients connect again |

[Notifications](notifications.md) of the kind `load-balancer` tell when a server goes down or comes back, and when none works.

## Encryption and protocols

=== "Web interface"

    ![TLS to the servers](images/gui/load-balancer/_tls.png)

=== "Command line"

    ```
    fw# set server-pool api server api1 address 192.168.1.50 port 8443
    fw# set server-pool api server-tls verify server-name api.example.com http2
    fw# set server-pool api proxy-protocol v2
    ```

<!-- pictures: set server-pool shop server web1 address 192.168.1.10 port 8443; set server-pool shop server-tls verify server-name shop.example.com http2 -->

`server-authority` takes the certificate of your own authority, and `client-certificate` names the one that the firewall shows to the servers (mTLS).
`proxy-protocol` tells the servers the address of the visitor, also for TCP. They must expect it, or they refuse
every connection.

## Timeouts, retries and error page

=== "Web interface"

    ![Timeouts and retries](images/gui/load-balancer/_timeouts.png)

=== "Command line"

    ```
    fw# set server-pool web server w1 address 192.168.1.60 port 80
    fw# set server-pool web connect-timeout 3 response-timeout 120 queue-timeout 30
    fw# set server-pool web idle-timeout 7200
    fw# set server-pool web retries 2 retry-requests
    fw# set server-pool web error-page "<h1>Back soon</h1>"
    ```

<!-- pictures: set server-pool shop server web1 address 192.168.1.10 port 8080; set server-pool shop connect-timeout 3 response-timeout 120 queue-timeout 30 -->

`retry-requests` asks another server when one gives no answer or 502, 503 or 504. It only repeats GET, HEAD and OPTIONS, because
another try of anything else could order twice.

## Status of frontends, backends and servers

<!-- pictures: set server-pool shop server web1 address 192.168.1.10 port 8080; set server-pool mail server mx1 address 192.168.1.30 port 25 -->

=== "Web interface"

    **Policies and objects › Load balancer › Status** shows each frontend, which is a port that visitors reach, and each backend with
    its servers: status, sessions, queue, errors, 4xx and 5xx responses and response time.

    ![The status](images/gui/load-balancer/load-balancers.png)

=== "Command line"

    ```
    fw> show load-balancers
    ```

Totals begin again when a commit changes the load balancer.

## Take a server out

=== "Web interface"

    **Policies and objects › Load balancer › Status**: choose **Drain** or **Maint** next to the server, and **Ready** to put it back.

=== "Command line"

    ```
    fw> load-balancer drain shop web2
    fw> load-balancer off shop web2
    fw> load-balancer on shop web2
    ```

**Drain** (`drain`) lets visitors finish and sends no new ones. Visitors with `persistence cookie` stay. **Maint**, for maintenance (`off`), sends nothing any more. This works at once
and for all policies that use the load balancer. It is a version of its own in the history, and other changes in your draft wait.
In the configuration, `set server-pool shop server web2 draining` does the same as **Drain**, with the next commit.

## Cards and reports

<!-- pictures: set server-pool shop server web1 address 192.168.1.10 port 8080 -->

**Add as a dashboard** on the page **Status** makes a [dashboard](dashboards.md) with everything about the load balancer. Its cards can
also go on your other dashboards, with **Add cards**, in the group **Load balancer**:

| Card | Shows |
| --- | --- |
| Load balancer request rate, error rate, response time, availability | A graph over an hour to a month, of all backends or one |
| Load balancer servers | How many are up, down, in drain or maintenance |
| Backend server status | Each server with its health check, those that are down first |
| Load balancer frontends, Load balancer backends | Each of them with its traffic |

![A dashboard for the load balancer](images/gui/load-balancer/_balancer.png)

**Traffic and logs › Reports**, view **Load balancer**, has the same measurements with totals for each backend, as a CSV file too. It needs no records for reports:

![The report](images/gui/load-balancer/reports.load-balancer.png)

[Prometheus and OpenTelemetry](telemetry.md) get the state of each server as `ngfw_published_server_up`.

## Limits

- TCP only, no UDP.
- No Lua scripts, SPOE agents or FastCGI of HAProxy.
- Measurements over time are kept for 30 backends.
- Graphs show the five busiest backends. Choose one to see another.
- Settings of websites, such as host names, paths and certificates, belong to the [reverse proxy](published-services.md).
