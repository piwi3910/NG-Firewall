import type { Topic } from "../help";

/** Help behind the question marks of pages/found.tsx. */
export const texts = {
  kind: { doc: "devices#correct-what-a-device-is", text: "Overrides the device type from fingerprinting, on the map and in address objects that match devices by type." },
  system: { doc: "devices#correct-what-a-device-is", text: "Overrides the operating system from fingerprinting, on the map and in address objects that match devices by operating system." },
  name: { doc: "devices#correct-what-a-device-is", text: "Name of the device. Letters, digits, dashes and underscores. The device then stays known by its MAC address, and can be used in policies." },
  name2: { doc: "devices#add-a-device-to-an-object", text: "Name of the device. Letters, digits, dashes and underscores. The device then stays known by its MAC address, and can be used in policies." },
  user: { doc: "users", text: "Owner of the device. Policies for this user then match the traffic of the device, without a sign-in." },
  object: { doc: "devices#add-a-device-to-an-object", text: "Dynamic address object to which the device is added. It always holds the current IPv4 and IPv6 addresses of its devices." },
  fresh: { doc: "devices#add-a-device-to-an-object", text: "Name of the new address object, as policies show it." },
  disabled: { doc: "devices#how-the-firewall-looks", text: "Turns off device discovery and deletes all devices that were found. Named devices stay in the configuration." },
  listenOnly: { doc: "devices#how-the-firewall-looks", text: "Passive discovery only, from ARP, NDP, DHCP and traffic. The firewall then sends no probes and no name queries, and finds fewer details." },
  report: { doc: "devices#how-the-firewall-looks", text: "Writes a log entry and raises the event `device` when an unknown MAC address appears. Phones with a randomised MAC address appear as new in each network." },
  forgetDays: { doc: "devices#how-the-firewall-looks", text: "Deletes devices that were not seen for this number of days. The default is 30." },
} satisfies Record<string, Topic>;
