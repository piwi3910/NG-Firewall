import type { Topic } from "../help";

/** Help behind the question marks of pages/time.tsx. */
export const texts = {
  transport: { doc: "time#settings-that-both-sides-share", text: "Encapsulation of the PTP messages: UDP over IPv4, UDP over IPv6, or Ethernet (layer 2). It has to be the same on both sides. A port that is a member of a bridge needs Ethernet. The default is IPv4." },
  domain: { doc: "time#settings-that-both-sides-share", text: "PTP domain number, 0 to 127. It keeps several PTP systems in one network apart and has to be the same on both sides. The default is 0." },
  delay: { doc: "time#settings-that-both-sides-share", text: "Delay mechanism, the same on both sides. End-to-end (E2E) works with every switch and is the default. Peer-to-peer (P2P) needs switches with PTP support (transparent or boundary clocks), or a direct cable." },
  type: { doc: "time#a-gps-receiver-or-another-clock", text: 
      "- Server: one NTP server\n" +
      "- Pool: a hostname with several NTP servers behind it\n" +
      "- GPS: a GNSS receiver on a USB or serial port (NMEA)\n" +
      "- PPS: only a pulse per second, which needs another source for the time of day\n" +
      "- Hardware clock: a PTP clock device that something else keeps right, such as the host of a virtual machine\n" +
      "- PTP: a PTP grandmaster in the network of an interface",
  },
  address: { doc: "time#follow-other-time-servers", text: "Hostname or IP address of the NTP server or pool, such as `time.cloudflare.com`. With NTS, use the name in its certificate." },
  nts: { doc: "time#follow-other-time-servers", text: "Network Time Security (RFC 8915) authenticates the answers of the server, so nobody on the way can forge them. The server has to support it, such as `time.cloudflare.com` and `nts.netnod.se`. It uses TCP port 4460 for the key exchange." },
  key: { doc: "time#follow-other-time-servers", text: "Symmetric key that authenticates the answers, for a server without NTS. Both sides need the same key ID, hash algorithm and secret. Define keys at the end of this page." },
  device: { doc: "time#a-gps-receiver-or-another-clock", text: "Device file of the GNSS receiver on a USB or serial port, such as `/dev/ttyACM0` or `/dev/ttyUSB0`. Detected receivers are in the list. The baud rate is found automatically. The antenna needs a view of the sky." },
  device2: { doc: "time#a-gps-receiver-or-another-clock", text: "PPS device, such as `/dev/pps0`. It marks exactly when a second starts but not which one, so another source has to provide the time of day." },
  device3: { doc: "time#a-gps-receiver-or-another-clock", text: "PTP hardware clock (PHC), such as `/dev/ptp0`. Only choose one that something else disciplines, such as the clock of the host for a virtual machine. The clock in an ordinary network card runs free." },
  interface: { doc: "time#follow-a-ptp-server", text: "Interface whose network has the PTP grandmaster. The firewall finds it by itself. An interface with hardware timestamps is accurate to about a microsecond, one with software timestamps to some tens of microseconds. An interface can be a PTP client or server, not both." },
  pulseDevice: { doc: "time#a-gps-receiver-or-another-clock", text: "PPS device for the pulse of this receiver if it arrives separately, such as `/dev/pps0` from a pin. A pulse on the DCD line of the same serial cable is detected automatically." },
  offsetMs: { doc: "time#a-gps-receiver-or-another-clock", text: 
      "Milliseconds added to the time of the device, from -60000 to 60000. It compensates for the delay of NMEA messages from a receiver without PPS. `show time` tells how far it is off compared to the other sources.\n" +
      "\n" +
      "A clock in TAI, without leap seconds, needs `-37000`.",
  },
  prefer: { doc: "time#follow-other-time-servers", text: "The clock follows this source rather than others that are equally good, for example a receiver of your own before servers on the internet. A wrong source is still rejected." },
  disabled: { doc: "turning-off", text: "Does not use this time source, and keeps its settings." },
  servers: { doc: "time#follow-other-time-servers", text: "NTP servers or pools that the firewall follows without authentication. The default is the pool of Debian. Use at least three, so that one with the wrong time is outvoted." },
  intercept: { doc: "time#give-the-time-to-your-network", text: "Redirects NTP requests (UDP port 123) to other servers to this firewall, for zones that may use it. For devices with a hard-coded time server, or in networks without internet access. NTS requests to other servers then fail." },
  keepServing: { doc: "time#give-the-time-to-your-network", text: "Serves time even if no source has answered since the start. Clients then at least agree with each other, although the time can be wrong. For isolated networks. By default clients get no usable answer until the clock is synchronised." },
  certificate: { doc: "time#encrypted-requests-from-devices", text: "Certificate for Network Time Security (NTS). Clients connect to a name in it on TCP port 4460 for the key exchange, and then get authenticated answers. Empty turns NTS off. Plain NTP keeps working in both cases." },
  accessControl: { doc: "time#give-the-time-to-your-network", text: "Zones whose clients may use this firewall as their NTP server. DHCP clients of this firewall learn its address automatically, with IPv4 and IPv6. Other clients need it as their time server." },
  referenceClocks: { doc: "time#follow-other-time-servers", text: "Time sources with settings of their own: authenticated NTP servers, GNSS receivers, PPS signals and PTP grandmasters. They count next to the plain NTP servers above. Once one source is authenticated, sources without authentication can no longer outvote it." },
  ptpServer: { doc: "time#be-a-ptp-server", text: "Makes this firewall a PTP grandmaster (IEEE 1588-2008, default profile, multicast) on an interface. For audio and video over IP (AES67, Dante, SMPTE ST 2110), measuring equipment and industrial devices that need more accuracy than NTP gives." },
  interface2: { doc: "time#be-a-ptp-server", text: "Port, VLAN or bond that serves PTP. With hardware timestamps, clients are accurate to about a microsecond, with software timestamps to some tens of microseconds. Wi-Fi, PPPoE, bridges and tunnels are not possible. No policy or zone access is needed." },
  perSecond: { doc: "time#be-a-ptp-server", text: "Sync messages per second, from 1 to 128. The default is 1. Audio over IP (AES67) usually needs 8." },
  priority: { doc: "time#be-a-ptp-server", text: "Priority 1 of the grandmaster, 0 to 255. With several PTP servers, clients follow the lowest value, and then the best clock class. The default is 128." },
  symmetricKeys: { doc: "time#follow-other-time-servers", text: "Symmetric keys for NTP authentication. Sources above can use them, and clients can check the answers of this firewall with them. Both sides need the same key ID, algorithm and secret. Prefer NTS where both sides support it." },
  id: { doc: "time#follow-other-time-servers", text: "Key ID, 1 to 65535, the same on both sides." },
  type2: { doc: "time#follow-other-time-servers", text: "Hash algorithm of the key, the same on both sides. SHA-256 is the default. Older equipment often supports only SHA-1 or MD5, which are weak." },
  secret: { doc: "time#follow-other-time-servers", text: "Shared secret, the same on both sides. Start with `HEX:` to enter bytes in hexadecimal, such as `HEX:1A2B…`. It is not shown again after saving." },
} satisfies Record<string, Topic>;
