import type { Topic } from "../help";

/** Help behind the question marks of pages/reverseproxy.tsx. That of the settings is in website.tsx. */
export const texts = {
  about: { doc: "published-services", text: "Each entry says how the firewall answers for one or more hostnames: TLS and certificates, routes, headers, limits, authentication and cache. Requests then go to a load balancer, or to the Ingresses of a Kubernetes cluster.\n\nAn entry does nothing by itself. A policy allows the traffic and refers to it, and several policies can share one. IPS, WAF and pre-authentication are settings of the policy." },
  websites: { doc: "published-services#a-website", text: "Policies that publish a website, through a reverse proxy above or with settings of their own. Editing one here changes the policy.\n\n- Backend: the load balancer, and how many of its servers are up\n- Certificate: the one that clients get, and its state\n- WAF: its mode, and suspicious requests\n- Requests: total since the load balancer was last reloaded" },
} satisfies Record<string, Topic>;
