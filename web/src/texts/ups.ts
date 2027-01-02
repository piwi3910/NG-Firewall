import type { Topic } from "../help";

/** Help behind the question marks of pages/ups.tsx. */
export const texts = {
  ups: { doc: "mobile-power", text: "Monitors an uninterruptible power supply. The firewall sends an alert when the mains power fails, and shuts down cleanly before the battery is empty." },
  connection: { doc: "mobile-power#a-ups-on-the-network", text: 
      "How the firewall reads the state of the UPS:\n" +
      "- USB cable to this firewall\n" +
      "- SNMP, for a UPS with a network management card\n" +
      "- NUT (Network UPS Tools), for a UPS on another machine that shares it, such as a NAS\n" +
      "\n" +
      "Connect a USB cable first. The option only shows once a UPS is detected.",
  },
  driver: { doc: "mobile-power", text: "NUT driver for the USB cable. `usbhid-ups` is the default and supports APC, Eaton, CyberPower and most others. Try `nutdrv_qx` for inexpensive models that do not answer." },
  server: { doc: "mobile-power", text: "Hostname or IP address of the machine that runs the NUT server, such as a Synology or QNAP NAS. The default port is 3493. Allow the address of this firewall there." },
  name: { doc: "mobile-power", text: "Name of the UPS on the NUT server. The default is `ups`, which Synology and QNAP use too." },
  username: { doc: "mobile-power", text: "Username on the NUT server. Only if the server asks for one." },
  password: { doc: "mobile-power", text: "Password of that user on the NUT server." },
  server2: { doc: "mobile-power#a-ups-on-the-network", text: "Hostname or IP address of the network management card. The default port is UDP 161. Give the card a static address, and keep the switch between it and the firewall on the UPS too: if the card goes silent for a minute during a power cut, the firewall shuts down." },
  snmpVersion: { doc: "mobile-power#a-ups-on-the-network", text: "Version 3 authenticates and encrypts, and is the default. Versions 1 and 2c send the community and all values in plain text, so use them only on a trusted management network." },
  community: { doc: "mobile-power#a-ups-on-the-network", text: "SNMP community for versions 1 and 2c, such as `public`. Read-only access is enough." },
  username2: { doc: "mobile-power#a-ups-on-the-network", text: "SNMPv3 user (security name) on the network card. Read-only access is enough, because the firewall never switches such a UPS." },
  password2: { doc: "mobile-power#a-ups-on-the-network", text: "SNMPv3 authentication passphrase, at least 8 characters." },
  authentication: { doc: "mobile-power#a-ups-on-the-network", text: "SNMPv3 authentication protocol, the same as on the network card. The default is SHA." },
  encryption: { doc: "mobile-power#a-ups-on-the-network", text: "SNMPv3 privacy protocol, the same as on the network card. The default is AES." },
  encryptionPassword: { doc: "mobile-power#a-ups-on-the-network", text: "SNMPv3 privacy passphrase, at least 8 characters. Empty uses the authentication passphrase." },
  shutdownPercent: { doc: "mobile-power", text: "Shuts the firewall down when the battery charge is at or below this percentage. The default is 20, the maximum 95. 0 ignores the charge. Whichever limit is reached first applies." },
  shutdownMinutes: { doc: "mobile-power", text: "Shuts the firewall down when the estimated runtime is this many minutes or less. The default is 5. 0 ignores the runtime." },
  onlyWarn: { doc: "mobile-power", text: "Sends alerts but never shuts the firewall down. It then loses power abruptly when the battery is empty." },
  keepOutlets: { doc: "mobile-power", text: 
      "By default the UPS turns its outlets off after the shutdown and on again when the mains power returns, so that the firewall boots by itself. Other equipment on the UPS loses power too.\n" +
      "\n" +
      "Turn this on to keep that equipment running. You then have to start the firewall by hand. Only a UPS on a USB cable can switch its outlets.",
  },
} satisfies Record<string, Topic>;
