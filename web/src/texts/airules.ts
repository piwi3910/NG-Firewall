import type { Topic } from "../help";

/** Help behind the question marks of pages/airules.tsx. */
export const texts = {
  modelRoutingRules: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Choose the target by model, profile, prompt class, size, time, budget or load. Evaluated in order, and the first match applies. Without a match, the requested model answers." },
  models: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Requested model names. Empty matches all." },
  profiles: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Profiles of the client. Empty matches everybody." },
  promptClasses: { doc: "ai-gateway#tell-kinds-of-questions-apart", text: "Prompt classes, of which the last message of the user has to match one. Empty matches any content." },
  during: { doc: "time-ranges", text: "Time ranges in which the rule applies. Empty means always." },
  action: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Sends the request to other targets, or refuses it." },
  message: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Error message that the application gets when the rule refuses a request. Empty uses a standard text." },
  minTokens: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Minimum input size in tokens, including the whole conversation so far. One page of text has about 500. Use it to send long inputs to a model with a large context window." },
  maxTokens: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Maximum input size in tokens, including the whole conversation so far. Use it to send short requests to a small model." },
  budgetUsed: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Applies once the profile of the client has used this percentage of its budget, 1 to 100. For example, a cheaper model answers from 80 percent on." },
  busyAt: { doc: "ai-gateway#choose-the-model-by-who-asks-when-and-what-about", text: "Applies only while a target has fewer concurrent requests than this. Above it, the next rule or the model itself takes over, so a cloud service can absorb the peaks of your own server." },
  disabled: { doc: "turning-off", text: "Skips this rule." },
  promptClasses2: { doc: "ai-gateway#tell-kinds-of-questions-apart", text: "Semantic classification of requests, trained with example prompts. Routing rules can match them. They need about 100 MB of additional memory, and run on the firewall." },
  examples: { doc: "ai-gateway#tell-kinds-of-questions-apart", text: "Example prompts, one on each line, as users would write them. About ten that differ from each other work well." },
  certainty: { doc: "ai-gateway#tell-kinds-of-questions-apart", text: "Confidence threshold in percent, 0 to 100: by how much a prompt has to be closer to this class than to others. The default is 10. A higher one classifies fewer prompts, with fewer errors." },
  mcpServers: { doc: "ai-gateway#give-ai-programs-tools", text: "Model Context Protocol (MCP) servers behind a single endpoint of the gateway. Their keys stay on the firewall, and profiles decide who may use them." },
  name: { doc: "ai-gateway#give-ai-programs-tools", text: "Name of the server. It becomes the prefix of its tools, so that the tools of several servers do not clash." },
  address: { doc: "ai-gateway#give-ai-programs-tools", text: "URL of the MCP endpoint (streamable HTTP), such as `http://192.168.1.20:8000/mcp`." },
  key: { doc: "ai-gateway#give-ai-programs-tools", text: "Key or token for the MCP server, if it requires one. It is stored encrypted and not shown again." },
  header: { doc: "ai-gateway#give-ai-programs-tools", text: "HTTP header for the key. By default `Authorization` with `Bearer`." },
  disabled2: { doc: "turning-off", text: "Offers none of the tools of this server." },
} satisfies Record<string, Topic>;
