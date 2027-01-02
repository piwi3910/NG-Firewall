# Security posture

The firewall looks at its own configuration and tells you two things: which settings let attackers in, and which
policies are not used, allow too much or are not needed. Most of what it finds comes with a change that you can
take over with one click. It changes nothing by itself, and nothing leaves the firewall.

=== "Web interface"

    1. **Protection › Security posture** shows the score and what to do, the most important first.
    2. **Open** leads to the setting. A button such as **Turn the policy off** makes the change in your draft.
    3. Look at the draft and commit it as always.

    ![The page Security posture](images/gui/security-check/security-check.png)

=== "Command line"

    ```
    fw> show security-check
    fw> show security-check open-to-internet/everything
    fw> configure
    fw# security-check fix open-to-internet/everything
    fw# show | compare
    fw# commit
    ```

    <!-- pictures: set address camera value 192.168.1.61; set address old-printer value 192.168.1.9; set policy camera from outside to inside destination camera service telnet action allow; set policy everything from outside to inside action allow log -->

    `show security-check checks` lists every check, `show security-check policies` only the advice on policies.

## The score

The score goes from 0 to 100. An important check counts more than two others together, and one that does not
apply, such as a check of published servers when there are none, does not count. While something important is
open, the score stays below 60. Advice on policies does not change it.

It is a help to see what to do next, not a proof that a network is safe. It knows the configuration of this
firewall, not the devices behind it.

| About | What it looks at |
| --- | --- |
| Who gets in | The web interface and SSH open to the internet, other services of the firewall open to the internet, a second factor for administrators and on the SSL VPN portal, API keys without an end, sign-ins that last too long, Google accounts of anybody, the certificate of the web interface |
| What passes | Policies that let the whole internet in, remote desktop, file shares and databases open to the internet, published websites without encryption, programs that send passwords without encryption, zones that reach each other without limits |
| Protection | Intrusion prevention, the web application firewall, threat blocking, blocks after failed sign-ins, DNS filtering, encrypted DNS, [weak encryption](encryption.md) and connections without any, SNMP without encryption, BGP without passwords |
| Upkeep | Updates, notifications, copies of the configuration, what is logged |

A zone counts as the internet when a default route leads there, or when its interface has a public address or
dials in, such as PPPoE. The names of zones don't matter.

A firewall can also be behind another router. Then its addresses there are private, and the internet gets in only
if that router passes it on. Services that are open to such a zone count less, and the text says why. If that zone
is the only one in use, the firewall is a device in the network of that router, and nothing counts as the
internet. The check never proposes to close the last way to the web interface and the command line.

## Advice on policies

| Advice | When |
| --- | --- |
| Never reached | A policy further up decides all its traffic. If that one does the opposite, the check proposes the other order |
| Not needed | A policy further down does the same for this traffic |
| Not used | A policy that allows something had no connection for 30 days |
| Allows more than is used | It allows any service, but the [reports](reports.md) saw only a few ports. The change names those services |
| Can be one | Two policies next to each other differ in one thing only |
| Matches nobody | Its address object should fill by itself, but is empty |
| Turned off | It is turned off for more than 30 days |
| Objects that nothing uses | Address objects, services and load balancers |

**Traffic recommendations** on the same page come from the recorded traffic, see [Suggestions](reports.md#suggestions).

A policy that blocks never counts as unused, because it can be right without ever matching. What is used once a
year, such as the way in for an auditor, looks unused. Accept that with a reason.

## When was a policy last used

The page **Policies** shows for each policy how many connections matched, and when the last one did. `show policies`
does the same. The record goes on over commits, restarts and updates. It starts again when you change what a policy
matches, and stays when you only rename it. The members of a [cluster](cluster.md) add up what they see.

=== "Web interface"

    ![Matches of each policy](images/gui/security-check/policies.png)

=== "Command line"

    ```
    fw> show policies
    ```

- The firewall looks every half minute, so the time of the last match is that exact.
- After a power cut, up to ten minutes can be missing.
- It counts from the first version that has this page, so nothing is unused in the first 30 days.

## New problems in a draft

`show security-check draft` tells what the draft would change about the findings:

```
fw> show security-check draft
```

Before a commit, the firewall compares the draft with what runs now. The dialog **Review and commit** lists what
the draft makes less safe, and so do `commit` and `commit check`. It is a warning. You can commit anyway.

<!-- pictures: set address camera value 192.168.1.61; set policy camera from outside to inside destination camera service telnet action allow -->

![A warning before the commit](images/gui/security-check/_commit.png)

## Accept a finding

Some things are as they are for a reason. Accept them, and they no longer lower the score:

=== "Web interface"

    Choose **Accept risk…** next to it and say why. The list **Accepted risks** below shows all of them, and there you can take it back.

    ![Accepting a finding](images/gui/security-check/security-check!accept-a-password-is-enough-to-manage-this-firewall.png)

=== "Command line"

    ```
    fw# security-check accept dangerous-port/work-from-home "Only until the VPN works"
    fw# commit
    fw> show security-check accepted
    ```

    To take it back, use `delete security-check accepted dangerous-port/work-from-home`.

Accepted findings are a part of the configuration, so they are in its history and can be shared by
[central management](central-management.md).

## Follow it over time

- The report by [email](reports.md) has the five most important open findings.
- [Prometheus](telemetry.md) can read `ngfw_security_score` and `ngfw_security_findings`. Neither includes the advice on policies.
- The [assistant](assistant.md) can read the result and explain it.
- Programs find the same at `/status/security-check` in the [API](api.md).
