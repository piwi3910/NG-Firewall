import type { Topic } from "../help";

/** Help behind the question marks of pages/kubernetes.tsx. */
export const texts = {
  name: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "Prefix of its pods, up to 20 lowercase letters, digits and dashes, such as wiki. Importing the same name again updates the project: services that are no longer in it are removed, volumes stay. Empty: the name in the file or of the chart." },
  text: { doc: "containers#docker-compose", text: "compose.yaml or docker-compose.yml. Services become pods with an address each. Images have to come from a registry, as build is not supported." },
  values: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "Values for ${NAME} in the Compose file, one NAME=value on each line." },
  manifest: { doc: "containers#kubernetes-manifests", text: "YAML, with --- between resources. Deployment, StatefulSet, DaemonSet, Pod, Service, Ingress, ConfigMap, Secret and PersistentVolumeClaim are supported." },
  chart: { doc: "containers#helm-charts", text: "OCI reference such as oci://registry-1.docker.io/bitnamicharts/redis, URL of a .tgz archive, or the name of a chart in the repository, such as grafana. Only public registries." },
  version: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "Chart version, such as 28.3.20. Empty: the latest stable version." },
  overrides: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "Overrides for values.yaml of the chart, in YAML. Empty: its defaults." },
  from: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "Zones that reach its published ports, LoadBalancer and NodePort services and ingresses. Adds a policy per zone. Required if it publishes any." },
  firewallAddress: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "On: destination NAT from the addresses of the firewall in the allowed zones, such as 192.168.1.1:8080. Off: each service gets a virtual IP of its own from IPAM. Ingresses always use the reverse proxy." },
  certificate: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "TLS certificate for its ingresses. Empty: the certificate that matches the hostname or secretName of the ingress." },
  about: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "Pods, policies and virtual IPs made from a Docker Compose file, a Kubernetes manifest or a Helm chart. They are ordinary settings in the draft, not objects in Kubernetes. Importing the same project name again updates it. Removing a project keeps its volumes." },
  interface: { doc: "containers#import-docker-compose-kubernetes-and-helm", text: "Bridge to which the pods are connected. Its zone decides about their traffic. By default the separate container network." },
} satisfies Record<string, Topic>;
