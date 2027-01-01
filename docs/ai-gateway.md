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

    1. **AI gateway › Gateway**: choose **On**, and under **Where it is** the zones that may use it. The page then
       shows which of the next steps are missing.
    2. **AI gateway › Providers**: press **Add provider** and enter the API key of your account.
    3. **AI gateway › Models**: press **Add model**. Enter the name that programs ask for, and who answers.
    4. **AI gateway › Who may use it**: press **Add profile**. Without further choices it lets everybody in those zones
       use all models.
    5. Commit. The page **Gateway** then shows the addresses to enter in your programs, usually after one to two minutes.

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

    **AI gateway › AI usage** shows the cost, tokens and requests over time, by person or device, model and profile, and how much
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

    1. **Protection › SSL inspection**: click **Make the certificate** and install it on the devices. Then choose
       **Check certificates only**, or open more if you like.
    2. **AI gateway › Gateway**: under **Programs that are not set up**, choose **Through the gateway** for the
       policy of these devices. In the policy itself it is the part **AI gateway**.
    3. Commit.

    ![Policies that send requests to the gateway](images/gui/ai-gateway/ai~programs-that-are-not-set-up.png)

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

    1. **AI gateway › Who may use it**: press **Add profile**.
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

    1. **AI gateway › Who may use it**: edit the profile.
    2. Under **Remove from requests**, choose what the services must not get.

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

    1. **AI gateway › Providers**: add one of the type **Another one, or a server of your own**
       with its address.
    2. **AI gateway › Models**: add both to **Answered by**, in the order you want. The names of the models at a server of
       your own are suggested, if it needs no key and the provider is committed.

    ![A model with a second choice](images/gui/ai-gateway/ai-models+chat.png)

=== "Command line"

    ```
    fw# set ai-gateway provider ollama type other address http://192.168.1.20:11434/v1
    fw# set ai-gateway provider anthropic type anthropic key YOUR-KEY
    fw# set ai-gateway model chat target ollama/llama3.3
    fw# set ai-gateway model chat target anthropic/claude-haiku-5-5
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
