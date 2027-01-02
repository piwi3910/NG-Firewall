import type { Topic } from "../help";

/** Help behind the question marks of pages/catalog.tsx. */
export const texts = {
  appCatalogue: { doc: "containers#app-catalogue", text: "Ready-made containers and virtual machines. They are downloaded with the commit, and their versions are kept up to date in a separate repository." },
  version: { doc: "containers#newer-apps-and-versions", text: "Version to install. The newest is the default. Some apps cannot be downgraded later without losing data." },
  from: { doc: "containers#app-catalogue", text: "Source zones that may reach the app. A policy is created for each. Devices in the same network as the app reach it without a policy." },
  place: { doc: "containers#where-devices-find-an-app", text: 
      "Where the app gets its address:\n" +
      "- Port mapping on the firewall address: destination NAT to an internal network\n" +
      "- Existing network: the app or machine joins it with an address of its own\n" +
      "- Separate network: clients need a route, which they have if this firewall is their gateway",
  },
  address: { doc: "containers#where-devices-find-an-app", text: "IP address of the app. By default a free one from the network. In a network where another router runs DHCP, choose one that it does not assign." },
  name: { doc: "containers#app-catalogue", text: "Name of the container or virtual machine: lowercase letters, digits and dashes." },
  hostName: { doc: "containers#publish-an-app-under-a-name", text: "Optional FQDN under which the reverse proxy publishes the web interface of the app, such as `app.example.com`. The name has to resolve to this firewall." },
  certificate: { doc: "containers#publish-an-app-under-a-name", text: "TLS certificate for this name. Without one, the app is published over unencrypted HTTP." },
  publishTo: { doc: "containers#publish-an-app-under-a-name", text: "Source zones that may reach the published name. Choose the external zone to publish it on the internet. Other ports of the app are not published." },
} satisfies Record<string, Topic>;
