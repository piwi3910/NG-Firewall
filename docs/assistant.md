# Assistant

An outside language model can explain the firewall, look for problems in the
configuration and the logs, and propose fixes. It is off until you turn it on.
It needs a key for the Claude API, which you pay for:

=== "Web interface"

    1. **Assistant › Assistant settings**: turn on **Use the assistant** and enter the key. **Save to draft** and commit.
    2. **Assistant › Assistant**: ask, or choose **Check the firewall**. **Review and apply** shows what a proposal changes.

    ![The settings of the assistant](images/gui/assistant/assistant-settings.png)

=== "Command line"

    ```
    fw# set assistant enabled api-key <key>
    fw# commit
    fw> assistant check
    fw> assistant ask "Why can the TV not reach the NAS?"
    fw> assistant apply 1
    fw> confirm
    ```

- **It only reads.** A fix is a proposal until an administrator applies it. The
  list of changes and the warnings come from the firewall, not from the model, and
  applying does exactly that or nothing. Unless you say otherwise, it goes back by
  itself when nobody confirms it within 5 minutes.
- **It cannot be talked into more.** Outsiders can write text into logs and host
  names to mislead it. So it has no function that changes something, and a proposal
  about users, groups, devices, sign-in, secrets, webhooks, decryption, containers,
  telemetry, the SSH bastion, central management or the assistant itself is refused. A
  misled model can still propose something unwise, so read the changes.
- **What leaves the firewall:** your questions and the parts of the configuration,
  status and logs that it asks for, each listed in the conversation. That includes
  addresses and names. Stored passwords and keys are replaced first, and so is what
  looks like one in a log. `without-logs` keeps the logs and the audit record here.
- `check-hours 24` looks for problems every day and reports an event when it finds
  some. `daily-tokens` limits the cost.

Only administrators can use it. Conversations are kept in memory and are gone
after a restart. It works with one Claude model at a time, `claude-opus-5-6` unless
you set another.
