# API

Everything the web interface and the command line do goes through one HTTP API, below
`https://<firewall>:4443/api/v1`.

Every firewall has the documentation of its own version, under **System › API** in the web interface. It works without
internet:

![All requests by subject](images/gui/api/api-docs.png)

- Open a request to see its parameters, the body it takes, what it answers and which roles may use it. **Schemas** lists
  every type, such as `Policy`.
- **Send** runs it on the firewall, with the rights of your session or of an [API key](api-access.md) that you paste. A request that
  changes something asks first, because it is real. Changes to the draft still wait for a commit.
- Under each request is the same one for `curl`. It expects an API key in `KVGUARD_TOKEN`.
- **OpenAPI file** downloads everything as OpenAPI 3.1, to generate a client or to open it in a tool such as Postman.
  Programs get it from `GET /openapi.json`.

![A request with its answer](images/gui/api/_sent.png)

The website has [the requests of the newest version](reference/openapi.html), and the file as
[openapi.yaml](reference/openapi.yaml).

WebSockets, which are the terminal and the screens of virtual machines, and the steps of signing in through another
service are described there, but cannot be sent from the page.

## Sign in

Make an [API key](api-access.md) for a program. It has no more rights than its user, and less if you set limits:

=== "Web interface"

    **System › API › API keys**: **New API key**. It is shown once.

=== "Command line"

    ```
    fw> token add backup script viewer
    ```

Send it as `Authorization: Bearer <key>`. The certificate of a new firewall is self-made. Copy it
from `/var/lib/kvguard/web.pem` as root, or give the web interface a
[certificate](certificates.md) that computers trust.

```
curl --cacert fw.pem --resolve kvguard:4443:192.168.1.1 \
  -H "Authorization: Bearer $KVGUARD_TOKEN" https://kvguard:4443/api/v1/status
```

## Change the configuration

The draft has a revision, so two programs cannot overwrite each other without noticing:

1. `GET /config/draft` returns the draft with its `revision`.
2. `PUT /config/draft` sends the changed configuration with that `revision`. If somebody else changed the
   draft meanwhile, it fails: read it again.
3. `POST /config/commit` uses it. With `confirmMinutes`, it goes back unless `POST /config/confirm` follows.

Or send commands of the command line, without the draft: `POST /changes` with `{"commands": ["set zone lab access ping"]}`
commits them at once, and goes back after 5 minutes unless `POST /config/confirm` follows. `POST /change-requests` takes the same
commands with a `title`, and leaves the commit to a person. It is the only way for a key that needs approval.

Passwords are returned as `********`. Sending that back keeps the stored one.

Status 401 means that the key is wrong, expired or disabled, 403 that it may not do this or not from this address, and 429 that it
sent more than its rate limit. `Retry-After` says when to try again.

Contents of dynamic address objects change at once, without a draft or a commit. The role `updater`
allows that and nothing else.
