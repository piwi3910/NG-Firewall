# AI gateway

One address on your network for AI services such as Claude, OpenAI and Gemini, or for a server of your own.
Your programs ask the firewall, and the firewall asks the service. So you decide who may use which models and
how much, and your API keys stay on the firewall. It is off until you turn it on, and uses nothing until then.

It is for programs that use an API: Claude Code, editors, scripts and home automation. Chat websites and apps
with a sign-in of their own, such as claude.ai and ChatGPT, can't go through it. Policies can
[allow or block](apps.md) those, or only let [accounts of your company](company-accounts.md) in.

## Turn it on

You need an account with an API key at a service, or a server of your own.

=== "Web interface"

    1. **Protection › AI gateway**: choose **On**, and under **Endpoint type** the zones that may use it. The page then
       shows which of the next steps are missing.
    2. **Protection › AI gateway › Providers**: press **Add provider** and enter the API key of your account.
    3. **Protection › AI gateway › Models**: press **Add model**. Enter the name that programs ask for, and who answers.
    4. **Protection › AI gateway › Access profiles**: press **Add access profile**. Without further choices it lets everybody in those zones
       use all models.
    5. Commit. The page then shows the addresses to enter in your programs, usually after one to two minutes.

    ![The page of the gateway](images/gui/ai-gateway/ai.png)
    ![Adding a provider](images/gui/ai-gateway/ai-providers+anthropic.png)

=== "Command line"

    ```
    fw# set ai-gateway from inside
    fw# set ai-gateway provider anthropic type anthropic key YOUR-KEY
    fw# set ai-gateway model claude-sonnet-5-6 target anthropic/claude-sonnet-5-6
    fw# set ai-gateway profile everybody
    fw# set ai-gateway enabled
    fw# commit
    fw# exit
    fw> show ai-gateway
    ```

## Set up your programs

Use the address of the firewall in the network of the program, here 192.168.1.1:

| Program | Setting |
| --- | --- |
| Claude Code, and others that speak to Anthropic | `ANTHROPIC_BASE_URL=http://192.168.1.1:4000` |
| Programs that speak to OpenAI | `OPENAI_BASE_URL=http://192.168.1.1:4000/v1` |

If a program insists on a key, enter any text. The gateway ignores it, because it knows who asks: the
[device](users.md) and the person it belongs to, or who signed in there. Each program can use each model,
also when the service behind it speaks the other format.

## See who uses it, and what it costs

=== "Web interface"

    **Protection › AI gateway › AI usage** shows the cost, tokens and requests over time, by person or device, model and profile, and how much
    of each budget is left. The card **AI usage** shows the cost on a [dashboard](dashboards.md).

    ![The page AI usage](images/gui/ai-gateway/ai-usage.png)

=== "Command line"

    ```
    fw> show ai-usage
    ```

Requests for a model without a known price count as requests and tokens, but not in the cost.

## Programs that you don't set up

A policy can send requests through the gateway that programs make straight to a service. The program notices
nothing, and pays with its own key. The first profile that fits decides about the models and limits, and
removes personal data.

The firewall has to open these connections. So each device needs its
[certificate](decryption.md#install-the-certificate). Start with a policy for one device.

=== "Web interface"

    1. **Protection › SSL inspection**: click **Create certificate** and install it on the devices. Then choose
       **Certificate inspection**, or open more if you like.
    2. **Protection › AI gateway**: under **Transparent redirect**, choose **Redirect to the gateway** for the
       policy of these devices. In the policy itself it is the part **AI gateway**.
    3. Commit.

    ![Policies that send requests to the gateway](images/gui/ai-gateway/ai~transparent-redirect.png)

    ![The AI gateway in a policy](images/gui/ai-gateway/policies=inside-to-internet.png)

=== "Command line"

    ```
    fw> make decryption-certificate
    fw# set decryption enabled
    fw# set policy inside-to-internet ai gateway
    fw# commit
    ```

- The services are Anthropic, OpenAI, Gemini, OpenRouter, Mistral, Groq, DeepSeek and xAI, at the addresses that
  their programs use. All other connections stay as they are.
- Models in a profile then also count by the name that the service has for them. Without models, all are allowed.
- `gateway-only` also refuses all other apps of the category `ai`, such as claude.ai, ChatGPT and GitHub Copilot.
  Programs that sign in on such a website, such as Claude Code with a subscription, then can't sign in.
- `set ai-gateway profile family replace-key` uses your keys and models for these requests too. That works for
  requests in the formats of OpenAI and Anthropic.
- While the gateway does not run, the requests go straight to the service. `set ai-gateway on-failure deny`
  refuses them.
- A program that does not accept the certificate is left alone for a day after its first attempt, unless
  `decryption on-failure` is `deny`. Some programs have their own list of certificates. For those made with Node.js,
  set `NODE_EXTRA_CA_CERTS` to the file of the certificate.

## Limits for each person

The first profile that fits decides, from top to bottom. If none fits, the gateway refuses.

=== "Web interface"

    1. **Protection › AI gateway › Access profiles**: press **Add access profile**.
    2. Choose users, groups or devices, the models and the budget. Drag the profile above those it should come before.

    ![A profile with a budget](images/gui/ai-gateway/ai-profiles+children.png)

=== "Command line"

    ```
    fw# set group children
    fw# set ai-gateway provider anthropic type anthropic key YOUR-KEY
    fw# set ai-gateway model fast target anthropic/claude-haiku-5-5
    fw# set ai-gateway profile children user children model fast budget period week dollars 5
    ```

- Everybody in a profile shares its limits and budget. For a budget for each child, make a profile for each.
- A budget in dollars only counts models with a known price. The firewall downloads the prices each day from
  openrouter.ai and from the list of LiteLLM on GitHub.
- After the budget is used up, the gateway refuses until the next day, week or month.
- In a [cluster](cluster.md), each firewall counts for itself.

## Keep personal data from the services

A profile can replace email addresses, card numbers, bank accounts (IBAN) and API keys in every request. The
service then gets `[email 1]` instead of the address.

=== "Web interface"

    1. **Protection › AI gateway › Access profiles**: edit the profile.
    2. Under **Redact sensitive data (DLP)**, choose what the services must not get.

    ![A profile that removes personal data](images/gui/ai-gateway/ai-profiles+careful.png)

=== "Command line"

    ```
    fw# set ai-gateway profile careful mask emails
    fw# set ai-gateway profile careful mask cards
    fw# set ai-gateway profile careful mask keys
    ```

- It is a help and not a guarantee. It misses what has another form, such as names, street addresses,
  passwords, and text in pictures and documents.
- The answers contain `[email 1]` too. A program that writes files for you, such as Claude Code, then writes
  that into them. So use it for chat and analysis, not for programs that change files with such data.
- Requests that are not JSON, such as recordings to write out, are refused in such a profile.

## A server of your own, and a second choice

A model can have several targets. The next one is used when the one before it fails.

=== "Web interface"

    1. **Protection › AI gateway › Providers**: add one of the type **Custom (OpenAI-compatible)**
       with its address.
    2. **Protection › AI gateway › Models**: add both to **Backends**, in the order you want. The names of the models at a server of
       your own are suggested, if it needs no key and the provider is committed.

    ![A model with a second choice](images/gui/ai-gateway/ai-models+chat.png)

=== "Command line"

    ```
    fw# set ai-gateway provider ollama type other address http://192.168.1.20:11434/v1
    fw# set ai-gateway provider anthropic type anthropic key YOUR-KEY
    fw# set ai-gateway model chat target ollama/llama3.3
    fw# set ai-gateway model chat target anthropic/claude-haiku-5-5
    ```

With several targets, **Load balancing** can also let them take turns, or ask the one with the least to do or the
one that answers soonest (`set ai-gateway model chat balance spread`, `least-busy` or `fastest`). A conversation that takes turns
stays with its target.

## Choose the model by who asks, when and what about

Routing rules send questions to another model than the one a program asks for, or refuse them. The first rule that fits
decides, from top to bottom. Without one, the model answers as usual. Rules can look at:

- the model that the program asks for, and the profile of who asks
- [time ranges](policies.md#policies-with-hours)
- what the question is about: its [prompt class](#tell-kinds-of-questions-apart)
- how long it is, with everything that was said before
- how much of the budget is used
- how busy the targets of the rule are

=== "Web interface"

    1. **Protection › AI gateway › Routing rules**: press **Add routing rule**.
    2. Choose when it counts, and under **Action** who answers, or that the gateway refuses. **More settings** has the length,
       the budget and how busy it is.
    3. Drag the rule above those it should come before, and commit.

    ![A rule for the end of the budget](images/gui/ai-gateway/ai-rules+cheap-at-the-end.png)

=== "Command line"

    ```
    fw# set ai-gateway provider anthropic type anthropic key YOUR-KEY
    fw# set ai-gateway provider ollama type other address http://192.168.1.20:11434/v1
    fw# set ai-gateway model chat target anthropic/claude-sonnet-5-6
    fw# set ai-gateway rule cheap-at-the-end model chat budget-used 80 target ollama/llama3.3
    ```

- To use a server of your own first and a service only for the rest, let the model be answered by the service. Then add a rule
  with the target `ollama/llama3.3` and `busy-at 2`.
- A rule with a time range starts and ends within a few seconds of its time.
- Rules don't count for requests that [programs send straight to a service](#programs-that-you-dont-set-up), unless the
  profile uses your keys for these.

## Tell kinds of questions apart

A prompt class is a kind of question, such as programming. You give examples, and the gateway compares the newest question
with those of each class. This happens on the firewall. Nothing is sent anywhere or stored.

=== "Web interface"

    1. **Protection › AI gateway › Prompt classes**: press **Add both** for two classes with examples, or **Add prompt class** for your own.
    2. Commit. After a minute or two, **Accuracy** shows whether the gateway can tell the examples apart.
    3. **Protection › AI gateway › Routing rules**: choose the class under **Prompt class**.

    ![A prompt class with its examples](images/gui/ai-gateway/ai-classes+code.png)
    ![How well each class works](images/gui/ai-gateway/ai-classes.png)

=== "Command line"

    ```
    fw# set ai-gateway provider anthropic type anthropic key YOUR-KEY
    fw# set ai-gateway model chat target anthropic/claude-haiku-5-5
    fw# set ai-gateway prompt-class code example "Fix the bug in this function"
    fw# set ai-gateway prompt-class code example "Why does this test fail?"
    fw# set ai-gateway prompt-class everyday example "What can I cook with chicken and rice?"
    fw# set ai-gateway prompt-class everyday example "Write a friendly email to my landlord"
    fw# set ai-gateway rule code-to-opus prompt-class code target anthropic/claude-opus-5-6
    fw# commit
    fw# exit
    fw> show ai-prompt-classes
    ```

- Make at least two classes, also one for everything else, so that there is something to compare with.
- It is a guess. Use it to choose a model, not to keep something secret or forbidden.
- It works best in English, and needs about 100 MB of memory more.

## Give AI programs tools

MCP servers (MCP) let AI programs look things up or do something, such as read tickets or switch a light. Programs reach all of
them at one address of the firewall. Your keys stay there, and profiles say who may use which server.

=== "Web interface"

    1. **Protection › AI gateway › MCP servers**: press **Add MCP server**, and enter its address and key.
    2. **Protection › AI gateway › Access profiles**: choose it under **MCP servers** in a profile. Nobody may use it before that.
    3. Commit. **Client configuration** shows what to enter in them.

    ![Adding a tool server](images/gui/ai-gateway/ai-tools+tickets.png)

=== "Command line"

    ```
    fw# set ai-gateway tool-server tickets address http://192.168.1.20:8000/mcp key YOUR-KEY
    fw# set ai-gateway profile everybody tool-server tickets
    ```

For Claude Code, with the address of the firewall in its network:

```
claude mcp add --transport http firewall http://192.168.1.1:4000/v1/mcp
```

- Tools have the name of their server in front, such as `tickets__search`.
- It offers tools only, not the prompts and files that some servers have too. Servers that run as a program on your computer
  (stdio) can't be used.
- Each call starts a new session at servers that want one. So a server can't remember something from one call to the next, such
  as an open web page.
- The limits of requests in a minute count for tools too.

## Rates, lengths and certainty

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `requests-per-minute` | Profile: most requests in a minute, for all its users together |
| `tokens-per-minute` | Profile: most tokens in a minute, for all its users together |
| `min-tokens` | Rule: only for prompts of at least this many tokens, with the conversation before |
| `max-tokens` | Rule: only for prompts of at most this many tokens, with the conversation before |
| `certainty` | Prompt class: how clearly a prompt must be nearer to this class than to others, in percent. Empty means 10 |

```
fw# set ai-gateway profile children requests-per-minute 20 tokens-per-minute 20000
fw# set ai-gateway rule long-to-local model chat min-tokens 20000 target ollama/llama3.3
```

`show ai-models` lists what a server of your own offers, to choose the targets of a model:

```
fw> show ai-models ollama
```

## Good to know

- It is [Fast LLM Proxy](https://github.com/azrtydxb/Fastllm-proxy) in a container, a
  [module](modules.md). The firewall sets it up and shows what it counts, so you never need its own screens.
- Questions and answers are never stored, only how much was used, when, by whom and with which model.
- Programs speak to the gateway without encryption, so choose only zones you trust. The firewall speaks
  to the services with encryption.
- While the gateway does not run, programs that use its address get no answers.
- It has no WebSockets, which a few programs need for live speech, and Codex with a ChatGPT sign-in.
- Programs that you don't set up reach the services directly, unless a policy sends them here or refuses them.
