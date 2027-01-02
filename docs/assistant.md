# Assistant

An outside language model can explain the firewall, look for problems in the
configuration and the logs, and propose fixes. You can ask it on every page of the
web interface about what is on your screen. It is off until you turn it on.

It works with any service or program that is compatible with OpenAI: it must speak
the Chat Completions API, with a model that can call functions. That can be a
service on the internet, a gateway of your company, or a program such as Ollama on
your own network, so that nothing leaves your network.

=== "Web interface"

    1. **System › Assistant**: enter the address of the service, such as `https://api.openai.com/v1`, and its API key. **Save to draft**.
    2. **List models** tests the address and the key. Choose a model.
    3. Choose **On** and commit.

    ![The settings of the assistant](images/gui/assistant/assistant.png)

=== "Command line"

    ```
    fw# set assistant enabled url https://api.openai.com/v1 api-key <key> model example-model
    fw# commit
    fw> assistant check
    fw> assistant ask "Why can the TV not reach the NAS?"
    fw> assistant apply 1
    fw> confirm
    ```

## Ask about what you see

**Assistant** at the top of every page opens the chat over the right side of
the page. It stays open while you choose other pages in the menu. A click on the page
minimizes it, and **Assistant** brings it back with what you typed. In a dialog, the button with the stars next to **Close**
does the same, so you can ask about a policy while you edit it.

![The assistant over the policies](images/gui/assistant/_panel.png)

With **Include this screen**, your question comes with the name of the page and
what it shows, also in the dialog that is open. Turn it off for a question that
has nothing to do with it. **Check the whole firewall** looks for problems
everywhere. **Review and apply** shows what a proposed fix changes.

## What it can do and what it gets

- **It only reads.** A fix is a proposal until an administrator applies it. The
  list of changes and the warnings come from the firewall, not from the model, and
  applying does exactly that or nothing. Unless you say otherwise, it goes back by
  itself when nobody confirms it within 5 minutes.
- **It cannot be talked into more.** Outsiders can write text into logs and host
  names to mislead it. So it has no function that changes something. It can propose a
  change to every setting, and a misled model can propose something unwise, so read
  the changes. Proposals that change who gets in, or where data of the firewall goes,
  are marked in red and ask you to confirm that you read them.
- **It cannot enter secrets**, such as passwords, keys and the addresses of webhooks,
  because you could not see in the proposal what they are. Enter those yourself.
- **It cannot lock you out completely.** A proposal after which nobody could open the
  web interface or the command line is refused. If it closes them for one zone only,
  the proposal says so.
- **What the service gets:** your questions, the text of the page, and the parts of the configuration,
  status and logs that it asks for, each listed in the conversation. That includes
  addresses and names. Stored passwords and keys are replaced first, and so is what
  looks like one in a log. Password fields, and keys and codes that a page shows only
  once, are left out. `without-logs` keeps the logs, the audit record and the text of
  pages here. The service then only gets the name of the page.
- **The address** needs `https://`. `http://` works only with an IP address on your
  own network, such as `http://192.168.1.20:11434/v1`. The key and the questions then
  cross that network unencrypted.
- `check-hours 24` looks for problems every day and reports an event when it finds
  some. `daily-tokens` limits the cost. Without it, the limit is 1,000,000
  tokens a day, and there is none for a service at a private IP address, such as a
  model on a machine of your own. Set it yourself if that machine passes the questions
  on to a service that costs money. One check can use 500,000 tokens.
- **How much fits** is up to the service, not the firewall. It can give a model less
  room than the model can use, such as with `--max-model-len` in vLLM. When the
  service cuts off an answer, the assistant goes on in smaller steps, and leaves out
  what it read earlier if the conversation is full. If that does not help, it tells
  you which limit was reached.

Only administrators can use it. Conversations and their proposals stay on the
firewall over a restart and an update. It keeps the last 30, each until 30 days after
its last message, in files that only root can read and with secrets replaced. They are
not in backups and do not go to a central server or the other member of a cluster.
Deleting a conversation removes its file, and turning the assistant off removes all. If
the firewall restarts while the assistant works, the conversation says so and you can
ask again. A proposal from before a restart is checked against the configuration of now
before it applies, like any other.

Before, it worked only with the Claude API. Those settings keep working: a key of
Anthropic without an address gets `https://api.anthropic.com/v1`, the
OpenAI-compatible address of that service. If you had entered an address of your own,
enter the OpenAI-compatible one of that gateway.

## Conversations

```
fw> show assistant
fw> show assistant 1
fw> assistant reply "And from the guest network?"
fw> assistant delete 1
fw> assistant models
```

`show assistant` lists the conversations, 1 is the newest. `assistant models` asks the service in the draft for its
models, which also shows whether its address and key work.
