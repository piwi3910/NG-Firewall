# API keys and AI agents

Programs and AI agents use the same [API](api.md) as the web interface and the command line, each with an
API key of its own. A key acts as a user, and its limits decide what it may do.

<!-- pictures: set zone inside interface eth1; set zone lab; set api mcp -->

## Make an API key

=== "Web interface"

    1. **System › API › API keys**: **New API key**, with a name. Administrators choose the user.
    2. Set the limits. A new key needs approval for changes and ends after 90 days, unless you choose something else.
    3. **Create API key**, and copy it. It is shown only once.

    ![A new API key](images/gui/api-access/api-keys!new-api-key.png)

=== "Command line"

    ```
    fw> token add admin terraform operator 90 section policies section addresses source 192.168.1.20 rate 300
    fw> token add admin agent 90 approval description "Claude Code on my laptop"
    fw> show users
    ```

| Limit | What it does |
|---|---|
| Role | The key has the rights of its user, and no more than this role |
| Expires | The key is refused afterwards. The alert `api-key` tells you a week before |
| Changes need approval | Commits are refused. The key makes [change requests](#change-requests) |
| Limit to sections | The key changes only these parts of the configuration. It cannot restart services, install updates or change users |
| Source addresses | Requests from elsewhere get status 403. Address objects follow when their contents change |
| Rate limit | More requests in a minute get status 429, `requests-per-minute` in the configuration |

A key can never make or change API keys, passwords and second factors, and never applies a change request. Keys
take effect at once, without a commit, and going back to an earlier version does not change them. The firewall
stores only a hash of the secret. Give each program a user or at least a key of its own: **Audit log** then shows who did what.

Limits without a use for the program cost nothing to set. For access from the internet, prefer a [VPN](vpn.md).

## Change, rotate or withdraw a key

=== "Web interface"

    **System › API › API keys**: choose the key and change its limits. **Rotate** makes a new secret, and the old one still works for the hours you
    choose. **Disabled** refuses the key until you turn it on again, and **Delete** withdraws it.

=== "Command line"

    ```
    fw> token change admin terraform rate 60 section routes no source
    fw> token change admin terraform off
    fw> token rotate admin terraform 24
    fw> token delete admin terraform
    ```

## Change requests

A change request holds commands, such as `set zone lab access ping`, with a title and a reason. The firewall checks them and
works out itself what they change. Nothing changes until an operator or administrator commits the request.

=== "Web interface"

    **System › Change requests**: choose one, read the changes and the warnings, then **Commit** or **Reject**. The bar at the top shows
    how many wait.

    ![Change requests](images/gui/api-access/change-requests.png)

=== "Command line"

    ```
    fw> show change-requests
    fw> change-request show 4
    fw> change-request apply 4
    fw> confirm
    fw> change-request reject 5 "Use the guest zone instead"
    ```

- A commit takes only the change request, and leaves the draft alone. It goes back by itself unless you confirm it.
- **Outdated** means that the configuration changed since, so the commands would now do something else. They can no longer be applied.
- Requests that change who gets in or where data goes are marked. Changes of users, sign-in and the API need an administrator.
- The alert `change-request` sends a [notification](notifications.md) for each new one.

## AI agents with MCP

The firewall is a server of the [Model Context Protocol](https://modelcontextprotocol.io), version 2026-07-28. Clients
with an older version work too. It is off until you turn it on.

=== "Web interface"

    **System › API › API keys**: turn on **MCP server for AI agents** under **Settings**, and commit. **Endpoints** shows its address.

    ![Settings and endpoints](images/gui/api-access/api-keys.png)

=== "Command line"

    ```
    fw# set api mcp
    fw# commit
    fw> show api
    ```

Then add `https://<firewall>:4443/mcp` to the client, such as Claude Code:

```
claude mcp add --transport http firewall https://fw.example.com:4443/mcp
```

The client opens the firewall in your browser. Sign in, check the limits, and choose **Allow** (OAuth 2.1). The access shows as an
API key of yours and ends when you delete that. It works only for MCP. A client without OAuth takes an API key:

```
claude mcp add --transport http firewall https://fw.example.com:4443/mcp --header "Authorization: Bearer $KEY"
```

The client must trust the [certificate](certificates.md) of the web interface, and use the same host name as your browser.
Clients that run on the internet, such as the website of an AI service, can only reach a firewall that is open to them.

| Tool | For | Needs |
|---|---|---|
| `show_configuration`, `describe_settings` | The configuration as commands, without secrets, and what the settings mean | |
| `find_operations`, `read_api` | Status and statistics, through the API | |
| `search_log`, `test_policy` | The log, and which policy some traffic hits | |
| `request_change`, `get_change_request` | Ask for a change, and see what became of it | Role operator or administrator |
| `commit_change`, `confirm_commit` | Change the configuration directly. It goes back after 5 minutes unless confirmed | The same, without approval |
| `call_api` | Everything else that the API can change | The same, without approval |

!!! warning "What an agent reads can mislead it"

    Logs and names of devices hold text that outsiders choose, and some of them write instructions for AI agents there. Keep
    **Changes need approval** on for agents, and read what you commit.

What an agent reads goes to the AI service that it uses. Secrets in the configuration stay hidden, but addresses, names and logs do not.

## Let programs in without the web interface

Zones with the access `https` reach the web interface and the API. To offer only the API, give a zone the access `api`:

=== "Web interface"

    **Policies and objects › Zones**: choose the zone and add **api** under **May use on the firewall**.

=== "Command line"

    ```
    fw# set zone lab access api
    ```

The zone then reaches the same port, but only the API and MCP with API keys: no web interface, passwords or sessions.
The interface where a connection comes in decides, so no request can get around it. This also counts when a policy to
the zone `firewall` opens the port. A zone that also has `https` keeps the web interface.

To sign in with OAuth, the browser needs a zone with `https`. In a [VRF](routing.md), all zones get only the API as soon as one
of them has `api` without `https`. The [Security posture](security-check.md) page tells you when the API is open to the internet.
