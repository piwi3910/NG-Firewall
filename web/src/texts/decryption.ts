import type { Topic } from "../help";

/** Help behind the question marks of pages/decryption.tsx. */
export const texts = {
  sslInspection: { doc: "decryption", text: "TLS inspection: validates certificates, or decrypts connections so that intrusion prevention, malware scanning and the AI gateway see their content. Policies choose the traffic." },
  inboundSetup: {
    doc: "decryption#open-connections-to-your-own-servers",
    text:
      "Decrypts connections to your own servers with the certificate and private key of the server, so clients need no CA certificate.\n" +
      "- Websites: send them to a load balancer in the policy. It terminates TLS, and the web application firewall inspects the requests\n" +
      "- Servers behind a port forward: import their certificate and private key under Certificates, and choose Inbound SSL inspection in the policy",
  },
  off: { doc: "decryption", text: "TLS connections pass unchanged. The firewall sees only the destination and the server name." },
  certificateInspection: { doc: "decryption#check-certificates-only", text: "Certificate inspection: blocks servers with an expired, untrusted or wrong certificate. Nothing is decrypted, and clients need no setup." },
  fullSslInspection: { doc: "decryption#open-connections", text: "Deep inspection: decrypts and re-encrypts connections (man in the middle). All clients have to trust the CA certificate of this firewall. Check whether the law requires you to inform users." },
  onFailure: { doc: "decryption#what-stays-closed", text: 
      "Failure mode for connections that cannot be decrypted, for example because the app uses certificate pinning:\n" +
      "- Fail open: they pass encrypted. The first attempt fails, and then the site is bypassed for a day. This is the default\n" +
      "- Fail closed: they are refused",
  },
  ports: { doc: "decryption", text: "Ports on which TLS is expected. Ports, ranges and services such as `https`. Empty uses 443 and 8443." },
  authority: { doc: "decryption#install-the-certificate", text: "CA that signs the certificates of decrypted connections. By default the firewall creates one. An intermediate CA of your company avoids the installation on devices that already trust its root. After a change, clients need the new one." },
  exceptHosts: { doc: "decryption#what-stays-closed", text: "Domains that are never decrypted or validated, such as `example.com` with all subdomains. Use it for banking and health, and for apps with certificate pinning. Domain lists work too." },
  exceptAddresses: { doc: "decryption#what-stays-closed", text: "Address objects, as source or destination, whose traffic is never decrypted or validated. For devices on which no CA certificate can be installed, such as televisions." },
  decryptAll: { doc: "decryption#what-stays-closed", text: "Also decrypts what is bypassed by default: services with certificate pinning, such as those of Apple and WhatsApp, and sites with an extended validation certificate, as many banks have. Expect broken apps." },
  caCertificate: { doc: "decryption#install-the-certificate", text: "This network inspects encrypted connections for attacks. To browse without certificate warnings, install the CA certificate of its firewall on your device." },
} satisfies Record<string, Topic>;
