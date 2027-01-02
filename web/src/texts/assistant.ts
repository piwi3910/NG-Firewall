import type { Topic } from "../help";

/** Help behind the question marks of pages/assistant.tsx. */
export const texts = {
  testConnection: { doc: "assistant", text: "Requests the list of models from the endpoint in the draft. This verifies the URL, the TLS connection and the API key. No configuration or log data is sent." },
  assistant: { doc: "assistant", text: "An assistant based on a large language model (LLM). It answers questions about this firewall, looks for problems and proposes changes, which apply only after your approval. It sends your questions, and the configuration, status and logs it needs for them, to the service below. Passwords and keys are always removed." },
  off: { doc: "assistant", text: "The assistant does not run, and nothing is sent to any service." },
  on: { doc: "assistant", text: 
      "Administrators can ask questions and have the firewall checked. Nothing changes without approval.\n" +
      "\n" +
      "Next, enter the URL of a service and a model. The button Assistant at the top of every page then opens it.",
  },
  url: { doc: "assistant", text: "Base URL of an API that is compatible with OpenAI, such as `https://api.openai.com/v1`. Self-hosted services work too, for example Ollama at `http://192.168.1.20:11434/v1`. Then nothing leaves your network." },
  apiKey: { doc: "assistant", text: "API key of the service. Self-hosted services often need none. It is stored encrypted and not shown again." },
  model: { doc: "assistant", text: "Model ID as the service names it, such as `gpt-4o` or `llama3.1:70b`. It has to support tool calling. Once the URL and key are saved, you can choose from the models of the service." },
  dailyTokens: { doc: "assistant", text: "Maximum number of tokens per day, input and output together, to limit the cost. The default is 1000000. Empty means unlimited for a service with a private IP address." },
  checkHours: { doc: "assistant", text: "Interval in hours at which the assistant looks for problems by itself and reports them. Each check uses tokens. Empty checks only when asked." },
  withoutLogs: { doc: "assistant", text: "Never sends log entries, the audit log or the text of the page. They contain IP addresses, device names and usernames. The assistant can then explain the configuration, but not what happened." },
} satisfies Record<string, Topic>;
