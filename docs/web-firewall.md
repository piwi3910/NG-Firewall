# Web application firewall

<!-- pictures: set acme email me@example.com accept-terms; set certificate shop domain shop.example.com challenge http zone outside; set published-service shop from outside mode https port 443 certificate shop host-name shop.example.com; set published-service shop server web1 address 192.168.1.10 port 8080 -->

Services published through the reverse proxy can be protected against attacks in the
requests themselves, such as SQL injection, scripts, reading files and known holes like
Log4Shell. It needs no policy and no module, and works for `https` and `http` services:

=== "Web interface"

    **Publishing › Web firewall**: choose **Detect only** for the service. How suspicious to be, and which applications run there, is in the service itself under **More settings**.

    ![Each service has its own choice](images/gui/web-firewall/web-firewall~look-for-attacks.png)

=== "Command line"

    ```
    fw# set published-service shop protection mode detect
    fw# commit
    fw> show log web
    fw> show web-firewall
    ```

Start with `detect`, which only writes to the log what it would stop. Add an exception
for each normal request that shows up, then change to `block`:

=== "Web interface"

    **Publishing › Web firewall** lists suspicious requests. **Allow** makes an exception from one. Then choose **Detect and block** for the service.

    ![The page Web firewall](images/gui/web-firewall/web-firewall.png)

=== "Command line"

    ```
    fw# set published-service shop protection exception editor field content path /admin
    fw# set published-service shop protection mode block
    ```

- The page Web firewall lists what was found, with a button that fills in the exception.
  An exception can name a `rule`, a `field` and a `path`. The more it names, the smaller it is.
- `protection app nextcloud` and `app wordpress` leave alone what is normal for them.
- `protection level 2` to `4` finds more, and also stops more normal requests.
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
come with updates of the firewall. While no service uses it, nothing of it runs. In our tests it took about
45 MB of memory, 4 MB more for each further service, and 1 millisecond of a processor for a normal request.
