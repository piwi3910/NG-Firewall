import type { Topic } from "../help";

/** Help behind the question marks of pages/kubernetesclusters.tsx. */
export const texts = {
  about: { doc: "kubernetes", text: "Your own Kubernetes clusters, such as K3s, Talos or a managed one. An operator in the cluster reports its services, ready pods, Ingresses, HTTPRoutes and certificates to this firewall.\n\n- Load balancers use the endpoints of a service as their servers\n- Reverse proxies answer for Ingresses and HTTPRoutes\n- Dynamic address objects hold nodes, pods and services\n\nChanges in the cluster apply without a commit. When the operator is silent, the last known servers stay in use. The Kubernetes on the firewall itself needs no operator." },
  zone: { doc: "kubernetes#install", text: "Zone where the nodes are. The firewall only uses addresses of this zone, whatever the cluster reports, so a cluster cannot open a way to other zones or to the firewall itself. Example: `servers`.\n\nThe zone needs the management access API, or HTTPS, for the operator to connect." },
  user: { doc: "kubernetes#install", text: "User whose API token the operator signs in with. It needs the role updater. Nobody else can then change what the firewall knows about the cluster.\n\nEmpty: any user with the role updater, and the button Connect is hidden. Use a separate user for each cluster." },
  disabled: { doc: "kubernetes", text: "The firewall uses nothing of this cluster and refuses what its operator sends. The settings are kept." },
  url: { doc: "kubernetes#install", text: "URL at which the operator in the cluster reaches the API of this firewall, such as `https://192.168.1.1`. The zone of the nodes needs the management access API or HTTPS." },
  routes: { doc: "kubernetes#ingresses-as-websites", text: "Hosts and paths of the class `kuvryn-guard` that the operator reports, with the reverse proxy that answers for them. Rejected: the hostname is not in the list of a reverse proxy, something else answers to it, or the backend is in another zone. The reason is below the status." },
  services: { doc: "kubernetes#services-behind-a-load-balancer", text: "Services that the operator reports, with their ports and the number of ready endpoints, and the load balancers that use them." },
} satisfies Record<string, Topic>;
