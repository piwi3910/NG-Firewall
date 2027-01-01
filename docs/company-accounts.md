# Company accounts only

People may use Google, Microsoft 365, ChatGPT, Claude and Slack with the accounts of your company, but not with
private ones. So documents don't leave through a private mailbox or chat. Other firewalls call this tenant
restrictions.

The firewall adds a note to each request that says which accounts are yours. The service reads it and refuses
the others. For that the firewall has to open the connections to these services, so each device needs its
[certificate](decryption.md#install-the-certificate).

=== "Web interface"

    1. **Protection › SSL inspection**: click **Make the certificate** and install it on the devices. Then choose
       **Check certificates only**, or open more if you like.
    2. **Protection › Company accounts**: enter the accounts of your company.
    3. Under **Where it counts**, choose **Company accounts only** for the policy of these devices, and commit. In the
       policy itself it is the part **Only company accounts**.

    ![Company accounts](images/gui/company-accounts/company-accounts.png)

    ![Company accounts in a policy](images/gui/company-accounts/policies=inside-to-internet.png)

=== "Command line"

    ```
    fw> make decryption-certificate
    fw# set decryption enabled
    fw# set company-accounts google example.com
    fw# set company-accounts microsoft example.com
    fw# set policy inside-to-internet company-accounts
    fw# commit
    ```

| Service | What to enter | What you need there |
| --- | --- | --- |
| `google` | The domains of your accounts | [Google Workspace](https://knowledge.workspace.google.com/admin/security/block-access-to-consumer-accounts) |
| `microsoft` | The domains or directory IDs of your tenants. `microsoft-directory` is your own, for its log | [Entra ID P1 or P2](https://learn.microsoft.com/entra/identity/enterprise-apps/tenant-restrictions) |
| `chatgpt` | The IDs of your workspaces | [ChatGPT Enterprise](https://help.openai.com/en/articles/20001323) |
| `openai` | The IDs of your organizations for the API, such as `org-abc123` | [An API organization](https://developers.openai.com/api/docs/guides/organization-blocking) |
| `claude` | The IDs of your organizations, for the website, the apps and the API | [An Enterprise plan or a Console organization](https://support.claude.com/en/articles/13198485) |
| `slack` | The IDs of your workspaces, the one that asks first | [Business+ or Enterprise](https://slack.com/help/articles/360024821873) |

## Good to know

- A service without an entry stays as it is.
- It is about signing in. What a service shows without an account stays visible.
- An app that does not accept the certificate is left alone for a day after its first attempt, and private
  accounts then work in it. `set decryption on-failure deny` stops such apps instead.
- Sites under **Never open or check** stay closed, so this does not count there.
- Only these policies open connections, and only those to the services in the list. For Google that includes
  YouTube, because browsers use one connection for both.
- Traffic past the firewall, such as over a mobile network or a VPN, is not covered.
