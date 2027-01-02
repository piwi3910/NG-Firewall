import type { Topic } from "../help";

/** Help behind the question marks of pages/monitoring.tsx. */
export const texts = {
  monitors: { doc: "monitoring#monitors", text: "Health checks at regular intervals. Static routes switch to their backup gateway when a monitor is down, and state changes can run actions." },
  type: { doc: "monitoring#monitors", text: 
      "Type of probe:\n" +
      "- Ping: ICMP echo\n" +
      "- TCP: connection to a port\n" +
      "- HTTP: request that has to return a success status\n" +
      "- DNS: a query to a server\n" +
      "- UPS: down while the UPS runs on battery",
  },
  target: { doc: "monitoring#monitors", text: "Hostname or IP address, such as `9.9.9.9`. For an HTTP probe a URL that starts with `https://` or `http://`. To monitor an internet link, use a host on the internet and not the gateway." },
  port: { doc: "monitoring#monitors", text: "TCP port that has to accept connections." },
  interface: { doc: "monitoring#monitors", text: "Interface through which probes are sent. Choose the one of the gateway when a route depends on this monitor. Otherwise probes use the backup route after a failover, and the monitor flaps." },
  intervalSeconds: { doc: "monitoring#monitors", text: "Interval between probes in seconds. The default is 10." },
  failures: { doc: "monitoring#monitors", text: "Number of equal results in a row before the state changes, in either direction. The default is 3, so an outage is detected after about 30 seconds." },
  onDown: { doc: "monitoring#monitors", text: "Actions to run when the state changes to down." },
  onUp: { doc: "monitoring#monitors", text: "Actions to run when the state changes to up again." },
  actions: { doc: "monitoring#monitors", text: "Steps that monitors, schedules and the watchdog can run: send a notification, call a webhook, reconnect an interface, edit a dynamic address object, switch an entry of the configuration on or off, or enable and disable interfaces and reboot devices of a network integration." },
  type2: { doc: "monitoring#monitors", text: "Type of the action. Switching an entry on or off changes the configuration. All others leave it unchanged." },
  url: { doc: "monitoring#monitors", text: "URL that gets an HTTP POST with a JSON body. It is stored encrypted and not shown again, as such URLs often contain a key." },
  text: { doc: "monitoring#monitors", text: "Additional text in the message." },
  interface2: { doc: "monitoring#monitors", text: "Interface to which the action applies." },
  object: { doc: "devices#static-and-dynamic-objects", text: "Dynamic address object to which the address is added, or from which it is removed." },
  address: { doc: "monitoring#monitors", text: "Host, network or range, such as `10.0.0.5`, `10.0.0.0/24` or `10.0.0.5-10.0.0.9`." },
  kind: { doc: "turning-off#by-time-or-when-something-fails", text: "Type of the entry to switch on or off, such as a policy, a route or an interface." },
  item: { doc: "turning-off#by-time-or-when-something-fails", text: "Entry to switch. The change is committed as a separate version in the history. A draft with other changes is not affected." },
  controller: { doc: "switches#enable-and-disable-interfaces-and-reboot-devices", text: "Network integration with the device. Vendors whose API does not offer this action are left out: Aruba for interfaces, SONiC and SNMP for a reboot." },
  deviceInterface: { doc: "switches#enable-and-disable-interfaces-and-reboot-devices", text: "Interface on the device, such as `wwan` of an OpenWrt router. A menu once the device is connected. If the device does not answer, the action is tried again for up to an hour." },
  device: { doc: "switches#enable-and-disable-interfaces-and-reboot-devices", text: "Device of this controller to reboot. If it does not answer, the action is tried again for up to 10 minutes." },
  time: { doc: "monitoring#schedules", text: "Local time of the firewall, such as `04:30`. Empty if the schedule repeats, or runs when a time range begins." },
  everyMinutes: { doc: "monitoring#schedules", text: "Interval in minutes, in place of a fixed time." },
  days: { doc: "monitoring#schedules", text: "Weekdays on which the schedule runs. Empty means every day." },
  during: { doc: "time-ranges", text: "With a time or interval, runs only within these time ranges. Without either, it runs once each time a range begins." },
  actions2: { doc: "monitoring#schedules", text: "Actions to run, in this order." },
} satisfies Record<string, Topic>;
