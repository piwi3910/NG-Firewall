# API

Everything the web interface and the command line do goes through one HTTP API, below
`https://<firewall>/api/v1`.

- [All requests, to read and search](openapi.html)
- [openapi.yaml](openapi.yaml), OpenAPI 3.1, for generating a client

## Sign in

Make an [API key](../api-access.md) for the program. It has no more rights than its user, and less if you set limits:

```
fw> token add backup script viewer
```

Send it as `Authorization: Bearer <key>`. The certificate of a new firewall is self-made. Copy it
from `/var/lib/kvguard/web.pem` as root, or give the web interface a
[certificate](../certificates.md) that computers trust.

```
curl --cacert fw.pem --resolve kvguard:443:192.168.1.1 \
  -H "Authorization: Bearer $TOKEN" https://kvguard/api/v1/status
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
