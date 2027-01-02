# Web application firewall

<!-- pictures: set acme email me@example.com accept-terms; set certificate shop domain shop.example.com challenge http zone outside; set server-pool shop server web1 address 192.168.1.10 port 8080; set policy shop from outside service https action allow send-to pool shop mode https certificate shop host-name shop.example.com -->

Websites that a policy sends to a [load balancer](published-services.md) can be protected against attacks in the
requests themselves, such as SQL injection, scripts, reading files and known holes like
Log4Shell. It is a part of that policy, needs no module, and works for `https` and `http`:

=== "Web interface"

    **Policies and objects › Policies**: open the policy of the website, and add **Web application firewall (WAF)**. It starts in the mode **Detect**. In a policy without a reverse proxy, this adds the reverse proxy too.

    ![The policy of a website with its web firewall](images/gui/web-firewall/policies=shop.png)

    The page **Policies and objects › WAF profiles** has the same choice for all websites together:

    ![Each website has its own choice](images/gui/web-firewall/web-firewall~look-for-attacks.png)

=== "Command line"

    ```
    fw# set policy shop web-firewall mode detect
    fw# commit
    fw> show log web
    fw> show web-firewall
    ```

Start with `detect`, which only writes to the log what it would stop. Add an exception
for each normal request that shows up, then change to `block`:

=== "Web interface"

    **Policies and objects › WAF profiles** lists suspicious requests. **Allow** makes an exception from one. Then choose **Detect and block** for the website.

    ![The page WAF profiles](images/gui/web-firewall/web-firewall.png)

    How suspicious to be, the exceptions and which applications run there are in a profile, which several policies can share.

    ![A profile](images/gui/web-firewall/web-firewall+shop.png)

=== "Command line"

    ```
    fw# set web-firewall profile shop exception editor field content path /admin
    fw# set policy shop web-firewall mode block profile shop
    ```

- The page WAF profiles lists what was found, with a button that fills in the exception.
  An exception can name a `rule`, a `field` and a `path`. The more it names, the smaller it is.
- `app nextcloud` and `app wordpress` in a profile leave alone what is normal for them.
- `level 2` to `4` finds more, and also stops more normal requests.
- A visitor whose request is stopped sees a reference. Search the log for it.
- The log has the name of a parameter, cookie or header, never its value, because that can be a
  password. The same finding from the same address is logged once in ten seconds.
- While the inspection starts or is down, requests pass. `set web-firewall on-failure deny`
  refuses them instead.

It reads the first megabyte of a body. A longer form or document is refused (rule 10001), and of
a longer upload only the beginning is inspected. Pictures, video and `application/octet-stream` are not read,
and neither are the answers of your servers or what goes through a WebSocket. It makes known attacks harder. It
does not replace updates of the application.

The inspection is [OWASP Coraza](https://coraza.io) with the
[OWASP Core Rule Set](https://coreruleset.org), both under the Apache License 2.0. New rules
come with updates of the firewall. While no policy uses it, nothing of it runs. In our tests it took about
45 MB of memory, 4 MB more for each further website, and 1 millisecond of a processor for a normal request.
