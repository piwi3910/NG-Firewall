import type { Topic } from "../help";

/** Help behind the question marks of pages/kubernetes.tsx. */
export const texts = {
  text: { doc: "containers#kubernetes-files", text: "Kubernetes manifest in YAML. It can hold several resources, separated by `---`." },
  from: { doc: "containers#kubernetes-files", text: "Source zones that may reach Services of the type LoadBalancer and Ingresses from this file. A policy is created for each." },
  certificate: { doc: "containers#kubernetes-files", text: "TLS certificate for the Ingresses. By default the one whose name matches that of the Ingress." },
  interface: { doc: "containers#kubernetes-files", text: "Bridge to which the pods are connected. Its zone decides about their traffic. By default the separate network for apps." },
} satisfies Record<string, Topic>;
