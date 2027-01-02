# Tenant restrictions

People may use Google, Microsoft 365, ChatGPT, GitHub, Slack and others with the accounts of your company, but not
with private ones. So documents don't leave through a private mailbox or chat.

The firewall adds a header to each request that says which tenants are yours. The service reads it and refuses
the others. For that the firewall has to open the connections to these services, so each device needs its
[certificate](decryption.md#install-the-certificate).

A tenant restriction is an object with a name. In it, each service has its own switch, allowed tenants and bypass.
[Policies](policies.md) and the [proxy](proxy.md) then use it, and you can have several, such as one for the office and one for
guests.

=== "Web interface"

    1. **Protection › SSL inspection**: click **Create certificate** and install it on the devices. Then choose
       **Certificate inspection**, or open more if you like.
    2. **Protection › Tenant restrictions**: click **Add tenant restriction**, give it a name, and choose the first
       service with its allowed tenants.
    3. Below it, **Services** lists all services. Turn on the ones you want, and enter the tenants of each.
    4. Under **Policies**, choose it for the policy of these devices, and commit. In the policy itself it is the part
       **Tenant restrictions**.

    ![Tenant restrictions](images/gui/company-accounts/company-accounts.png)

    ![Tenant restriction in a policy](images/gui/company-accounts/policies=inside-to-internet.png)

=== "Command line"

    ```
    fw> make decryption-certificate
    fw# set decryption enabled
    fw# set tenant-restriction office-accounts service google tenant example.com
    fw# set tenant-restriction office-accounts service microsoft tenant example.com
    fw# set tenant-restriction office-accounts service slack tenant T0123ABCD
    fw# set policy inside-to-internet tenant-restriction office-accounts
    fw# commit
    ```

## Services

| Service | `tenant` is | What you need there |
| --- | --- | --- |
| `google` | A domain of your accounts. `visitor_accounts` also allows visitor sessions | [Google Workspace](https://knowledge.workspace.google.com/admin/security/block-access-to-consumer-accounts) |
| `microsoft` | A domain or directory ID of your tenant. `directory` is your own, for its log | [Entra ID P1 or P2](https://learn.microsoft.com/entra/identity/enterprise-apps/tenant-restrictions) |
| `microsoft-v2` | Your tenant and its policy, as `ID:ID`. One only, and not together with `microsoft` | [Entra ID P1 or P2, with tenant restrictions v2](https://learn.microsoft.com/entra/external-id/tenant-restrictions-v2) |
| `chatgpt` | The ID of a workspace | [ChatGPT Enterprise](https://help.openai.com/en/articles/20001323) |
| `openai` | The ID of an organization for the API, such as `org-abc123` | [An API organization](https://developers.openai.com/api/docs/guides/organization-blocking) |
| `claude` | The ID of an organization, for the website, the apps and the API | [An Enterprise plan or a Console organization](https://support.claude.com/en/articles/13198485) |
| `cursor` | The number of an organization or team, such as `org:1001` or `team:70` | [An Enterprise plan](https://cursor.com/docs/enterprise/tenancy-restriction) |
| `github` | The ID of an enterprise, up to 20 | [Enterprise Cloud with managed users, where an owner enabled it](https://docs.github.com/en/enterprise-cloud@latest/admin/configuring-settings/hardening-security-for-your-enterprise/restricting-access-to-githubcom-using-a-corporate-proxy) |
| `slack` | The ID of a workspace or organization, the one that asks first | [Business+ or Enterprise](https://slack.com/help/articles/360024821873) |
| `atlassian` | Your organization and its policy, as `ID:ID`. One only | [Atlassian Guard Standard](https://support.atlassian.com/security-and-access-policies/docs/manage-access-to-external-sites/) |
| `notion` | The ID of a workspace | [An Enterprise plan](https://www.notion.com/help/network-control) |
| `webex` | A domain of your accounts | [Webex](https://help.webex.com/article/m0jby2) |
| `dropbox` | The ID of your team | [An Enterprise plan](https://help.dropbox.com/security/network-control) |

A service that is not in the list stays as it is.

## Turn a service off

Each service has a switch in front. Off, people can use it with any account again, and its settings stay for later.
The other services are still restricted.

=== "Web interface"

    **Protection › Tenant restrictions**: click the switch of the service, and commit.

=== "Command line"

    ```
    fw# set tenant-restriction office-accounts service slack disabled
    fw# commit
    ```

## Bypass

Some people or devices need another account in one service, such as a partner with a Microsoft 365 of their own, or a
meeting room with a shared Google account. Leave them out from that service only:

=== "Web interface"

    **Protection › Tenant restrictions**: click the pencil of the service. **Bypass: users and groups** and
    **Bypass: source addresses** say for whom it does not count.

    ![Bypass of a service](images/gui/company-accounts/company-accounts!edit-office-accounts-google-workspace.png)

=== "Command line"

    ```
    fw# set user carl
    fw# set address meeting-room type static value 192.168.1.60
    fw# set tenant-restriction office-accounts service microsoft bypass-user carl
    fw# set tenant-restriction office-accounts service google bypass-source meeting-room
    fw# commit
    ```

Their connections to this service are not even opened, unless the policy opens them for another reason. All other services stay
restricted for them. To leave somebody out from all services, give them a policy of their own without a restriction.

## Through the proxy

Devices that use the [proxy](proxy.md) of the firewall get the tenant restriction that is chosen there. If the policy of a
connection has one of its own, that one counts.

```
fw# set proxy enabled from inside
fw# set proxy tenant-restriction office-accounts
```

## Check that it works

The page shows the status of each service, and so does the command line:

```
fw> show tenant-restrictions
```

| Status | Meaning |
| --- | --- |
| Enforced | Its connections are decrypted, and the service gets the header |
| Partly enforced | Some of its hosts are excluded from SSL inspection, or a device does not accept the certificate. The reason and the devices stand below it |
| Not decrypted | SSL inspection is off, has no certificate, or excludes all hosts of the service. Then it cannot be restricted |
| Not applied | No policy and no proxy uses this restriction |
| Disabled | The service is turned off |

## Good to know

- It is about signing in. What a service shows without an account stays visible.
- An app that does not accept the certificate is left alone for a day after its first attempt, and private
  accounts then work in it. `set decryption on-failure deny` stops such apps instead. The apps of Dropbox and the mobile apps
  of Atlassian are known for this.
- Sites under **Exclusions** stay closed, so this does not count there.
- Only connections to the services that are on get opened for this. For Google that includes
  YouTube, because browsers use one connection for both.
- GitHub over SSH has no such header. Block port 22 to GitHub if that matters.
- Traffic past the firewall, such as over a mobile network or a VPN, is not covered.
- Before, there was one list for all policies. An update makes a tenant restriction named `company` of it, with the same
  services and policies.
