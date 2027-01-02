import type { Topic } from "../help";

/** Help behind the question marks of pages/ai.tsx. */
export const texts = {
  aiGateway: { doc: "ai-gateway", text: "API gateway for large language models: one endpoint for all applications, which holds the API keys and enforces profiles, budgets and routing. It is based on Fast LLM Proxy, and compatible with the APIs of OpenAI and Anthropic." },
  off: { doc: "ai-gateway", text: "Applications connect to AI services directly, as far as the policies allow it." },
  on: { doc: "ai-gateway#turn-it-on", text: "Applications can use the gateway. It needs about 650 MB of memory, including Kubernetes." },
  from: { doc: "ai-gateway#turn-it-on", text: "Zones from which clients may reach the gateway. No policy is needed. The profiles then decide who may use which model." },
  port: { doc: "ai-gateway#turn-it-on", text: "TCP port of the gateway, 1024 to 65535. The default is 4000." },
  onFailure: { doc: "ai-gateway#programs-that-you-dont-set-up", text: 
      "Failure mode for requests that policies redirect here while the gateway is down:\n" +
      "- Fail open: they go directly to the service, without profiles and masking. This is the default\n" +
      "- Fail closed: they are refused",
  },
  transparentRedirect: { doc: "ai-gateway#programs-that-you-dont-set-up", text: "Transparent mode: a policy redirects requests to known AI services to the gateway, so that profiles also apply to applications without any configuration. It needs TLS decryption in that policy." },
  aiUsage: { doc: "ai-gateway#see-who-uses-it-and-what-it-costs", text: "Tokens, cost and refused requests by user, device, model and provider. Prompts and answers are never stored.\n\nThe prices of models are downloaded from openrouter.ai and GitHub." },
  aiProviders: { doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", text: "Upstream services with their API keys: cloud services, or your own servers with Ollama or vLLM. Applications never get the keys." },
  type: { doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", text: "Service with its API format. Choose the last entry for your own server or any other service that is compatible with the API of OpenAI, such as Ollama or vLLM." },
  address: { doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", text: "Base URL of the API, such as `http://192.168.1.20:11434/v1` for Ollama." },
  key: { doc: "ai-gateway#turn-it-on", text: "API key from the console of the service. It is stored encrypted, sent only to this service, and not shown again. Your own servers often need none." },
  aiModels: { doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", text: "Model names that applications request. Each maps to one or more targets at the providers, with failover or load balancing between them." },
  name: { doc: "ai-gateway#turn-it-on", text: "Model name that applications put into their requests. It can be the real one, or an alias such as `fast`, which lets you change the model behind it at any time." },
  targets: { doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", text: "Targets that answer. If one fails, the next takes over." },
  provider: { doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", text: "Provider that runs the model." },
  model: { doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", text: "Model ID at the provider, such as `claude-sonnet-5-6` or `llama3.3`. Empty uses the same name." },
  balance: { doc: "ai-gateway#a-server-of-your-own-and-a-second-choice", text: 
      "- Priority order: the first that works. This is the default\n" +
      "- Round robin: an equal share of the conversations for each\n" +
      "- Least connections: the one with the fewest open requests\n" +
      "- Lowest latency: the one with the lowest response time",
  },
  accessProfiles: { doc: "ai-gateway#limits-for-each-person", text: "Profiles: who may use which models and tools, with rate limits, budgets and masking. They are evaluated in order, and the first match applies. Without a match the request is refused." },
  users: { doc: "ai-gateway#limits-for-each-person", text: "Users and groups to which the profile applies. Clients are identified by their device or sign-in, not by an API key. Empty matches anybody." },
  sources: { doc: "ai-gateway#limits-for-each-person", text: "Source address objects. Empty matches any device." },
  models: { doc: "ai-gateway#limits-for-each-person", text: "Models that may be requested. Empty allows all models of the gateway." },
  tools: { doc: "ai-gateway#give-ai-programs-tools", text: "MCP tool servers that may be used. Empty allows none." },
  budgetPeriod: { doc: "ai-gateway#limits-for-each-person", text: "Period after which the budget is reset: day, week or month. The default is a month." },
  budgetDollars: { doc: "ai-gateway#limits-for-each-person", text: "Cost limit in US dollars per period, for everybody in this profile together. Requests are refused once it is reached. Only models with a known price count, so your own servers are not limited by it." },
  budgetTokens: { doc: "ai-gateway#limits-for-each-person", text: "Token limit per period, input and output together, for everybody in this profile together." },
  mask: { doc: "ai-gateway#keep-personal-data-from-the-services", text: "Data loss prevention: replaces personal data and keys in requests with placeholders such as [email 1]. The service never sees the real values. The patterns find common formats only, so do not rely on them for free text." },
  replaceKey: { doc: "ai-gateway#programs-that-you-dont-set-up", text: "For redirected requests, uses the API keys and models of the gateway in place of those of the application. Without it, each application pays with its own key and gets the model that it requests." },
  requestsPerMinute: { doc: "ai-gateway#limits-for-each-person", text: "Rate limit in requests per minute, for everybody in this profile together. Empty sets no limit." },
  tokensPerMinute: { doc: "ai-gateway#limits-for-each-person", text: "Rate limit in tokens per minute, input and output together, for everybody in this profile together. Empty sets no limit." },
  disabled: { doc: "turning-off", text: "Keeps the entry in the configuration but does not apply it." },
  addAProvider: { doc: "ai-gateway#turn-it-on", text: "A cloud service with your API key, or a server of your own." },
  addAModel: { doc: "ai-gateway#turn-it-on", text: "The model name that applications request, and the provider behind it." },
  addAnAccessProfile: { doc: "ai-gateway#limits-for-each-person", text: "A profile for users, groups or devices. One without any condition and limit allows everybody in the zones of the gateway." },
} satisfies Record<string, Topic>;
