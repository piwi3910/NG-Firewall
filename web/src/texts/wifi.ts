import type { Topic } from "../help";

/** Help behind the question marks of pages/wifi.tsx. */
export const texts = {
  wifiRole: { doc: "wifi", text: 
      "- Access point: clients connect to this firewall\n" +
      "- Client: the firewall joins a Wi-Fi network, for example as a WAN link\n" +
      "\n" +
      "Some cards can do both at the same time, on the same channel.",
  },
  parent: { doc: "wifi#both-on-one-card", text: "Physical card that carries this additional network (SSID). Its channel and band apply to all networks on it." },
  wifiSsid: { doc: "wifi#make-a-wi-fi-network", text: "Network name (SSID), up to 32 bytes. Access points with the same name and security let clients roam." },
  wifiSecurity: { doc: "wifi#make-a-wi-fi-network", text: 
      "- WPA2/WPA3-Personal (transition mode): for all clients. This is the default\n" +
      "- WPA3-Personal (SAE): safest, required at 6 GHz, older clients cannot connect\n" +
      "- WPA2-Personal: only for old clients\n" +
      "- WPA2/WPA3-Enterprise (802.1X): accounts per user through RADIUS\n" +
      "- Open: no encryption",
  },
  wifiRadius: { doc: "wifi-accounts#a-remote-radius-server", text: "RADIUS server that authenticates the clients of this SSID. The default follows the choice under 802.1X accounts. Choose Built-in or Remote for an SSID that has to differ from it.\n\nWith a remote server, policies cannot match the users of this SSID." },
  wifiRadiusServers: { doc: "wifi-accounts#a-remote-radius-server", text: "Remote RADIUS servers for this SSID, in failover order: the next one is used when one does not answer. Empty means the default remote servers of the firewall. They need an IP address and the transport UDP." },
  password: { doc: "wifi#make-a-wi-fi-network", text: "Pre-shared key (PSK), 8 to 63 characters. Use at least 12, as a handshake with WPA2 can be recorded and attacked offline." },
  wifiCountry: { doc: "wifi#make-a-wi-fi-network", text: "Regulatory domain. It determines the channels, transmit power and radar detection (DFS). Choose the country in which the firewall is, as the law requires." },
  wifiBand: { doc: "wifi#make-a-wi-fi-network", text: "2.4 GHz has the longest range and the most interference. 5 GHz is faster at a shorter range. 6 GHz has the most free channels, but needs WPA3 and recent clients." },
  wifiChannel: { doc: "wifi#make-a-wi-fi-network", text: "Radio channel. The default is 6 at 2.4 GHz, 36 at 5 GHz and 37 at 6 GHz. Scan for networks to find one with fewer neighbors. Channels with radar detection (DFS) need a minute or more before the access point can transmit, and can be lost when radar is detected.\n\nUntil the country is committed, all channels are listed. Afterwards only those that the regulatory domain allows." },
  wifiWidth: { doc: "wifi#make-a-wi-fi-network", text: "Channel width in MHz. The default is 20 at 2.4 GHz and 80 otherwise. 80 or 160 MHz give higher throughput, 20 or 40 MHz more free channels and fewer collisions with neighbors." },
  wifiIsolate: { doc: "wifi#make-a-wi-fi-network", text: "Client isolation: clients on this network cannot reach each other at layer 2. For guest networks. Printers and casting devices on the same network then do not work." },
  wifiHidden: { doc: "wifi#join-a-wi-fi-network", text: "For a network that does not broadcast its SSID. The card then probes for it by name. Hiding an SSID is no protection, as every client reveals it." },
  wifiFourAddress: { doc: "wifi#join-a-wi-fi-network", text: "4-address mode (WDS): lets a Wi-Fi client interface be a member of a bridge. The access point has to support it too. Without it, use routing, with an address and zone of its own." },
} satisfies Record<string, Topic>;
