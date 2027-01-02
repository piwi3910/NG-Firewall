import type { Topic } from "../help";

/** Help behind the question marks of pages/certificates.tsx. */
export const texts = {
  email: { doc: "certificates#from-lets-encrypt", text: "Contact address of the ACME account. Optional. The CA may use it for notices about the account, but the firewall itself warns about expiry through Notifications." },
  acceptTerms: { doc: "certificates#from-lets-encrypt", text: "An ACME CA issues certificates only to accounts that accepted its terms of service. For Let's Encrypt they are at `letsencrypt.org/repository`, other CAs publish them on their website." },
  service: { doc: "certificates#other-acme-authorities", text: 
      "Public or private certificate authority that issues certificates with the ACME protocol (RFC 8555). The default is Let's Encrypt, which is free and trusted by all browsers.\n" +
      "\n" +
      "Use the staging CA of Let's Encrypt for tests, as it has no strict rate limits, but browsers do not trust it.",
  },
  directory: { doc: "certificates#other-acme-authorities", text: "URL of the ACME directory of the CA, such as `https://ca.example.com/acme/directory` for step-ca in your own network." },
  externalKeyId: { doc: "certificates#other-acme-authorities", text: "Key identifier for external account binding (EAB). ZeroSSL, Google Trust Services, Sectigo and others need it to link ACME requests to your account there. You find it in that account, often under ACME or EAB. Let's Encrypt does not need it." },
  externalKey: { doc: "certificates#other-acme-authorities", text: "HMAC key for external account binding (EAB) that belongs to the key ID. It is stored encrypted and not shown again." },
  forLetSEncryptLetsencrypt: { doc: "certificates#other-acme-authorities", text: "An ACME CA issues certificates only to accounts that accepted its terms of service. For Let's Encrypt they are at `letsencrypt.org/repository`, other CAs publish them on their website." },
  keyType: { doc: "certificates#other-acme-authorities", text: 
      "Algorithm and size of the private key. The default, ECDSA P-256, is fast and works with all current clients.\n" +
      "\n" +
      "Choose RSA 2048 for the built-in VPN client of Windows and for old devices. It takes effect at the next renewal.",
  },
  moreCas: { doc: "certificates#other-acme-authorities", text: "Additional CAs besides the default one: other ACME services such as ZeroSSL, a CA in your company, or an internal CA of this firewall for private names and addresses." },
  type: { doc: "certificates#other-acme-authorities", text: 
      "- ACME CA: a public or private CA that issues certificates automatically, such as Let's Encrypt, ZeroSSL or step-ca\n" +
      "- Internal CA: this firewall signs certificates itself. Clients trust them after you install the CA certificate on them",
  },
  devicesShowItToo: { doc: "certificates#an-authority-of-your-own", text: "Common name of the CA. Clients show it in the certificate details and in the list of installed CAs, so use a name that people recognise, such as `Example internal CA`." },
  chain: { doc: "certificates#an-authority-of-your-own", text: 
      "CA certificate in PEM format, with the certificates of its issuers. Use it for a subordinate CA that your company made for this firewall. Clients that trust the root CA of the company then need nothing else.\n" +
      "\n" +
      "Empty generates a new root CA that is valid for ten years.",
  },
  key: { doc: "certificates#an-authority-of-your-own", text: "Private key of that CA certificate in PEM format, without a passphrase. It is stored encrypted, and is part of configuration backups. Empty together with the certificate generates both." },
  server: { doc: "certificates#dns-providers", text: "Primary DNS server that accepts dynamic updates (RFC 2136), such as `192.168.1.5` or `192.168.1.5:53`. It has to be authoritative for the zone of the domain." },
  keyName: { doc: "certificates#dns-providers", text: "Name of the TSIG key that signs the updates, exactly as on the DNS server." },
  keyAlgorithm: { doc: "certificates#dns-providers", text: "HMAC algorithm of the TSIG key, the same as on the DNS server. The default is `hmac-sha256`." },
  dnsProviderAccounts: { doc: "certificates#dns-providers", text: "Credentials for the API of your DNS providers. ACME uses them for the DNS-01 challenge, and dynamic DNS to update records. Use an API token that may only edit the records of the domain, if the provider offers that." },
  provider: { doc: "certificates#dns-providers", text: "Company or server that hosts the DNS zone, which can be another one than the registrar. More than 200 are supported. Use RFC 2136 for a DNS server of your own, and `acmedns` or `httpreq` for a provider that is not in the list." },
  domains: { doc: "certificates#from-lets-encrypt", text: 
      "Subject alternative names (SAN) of the certificate. The first one is also the common name. `*.example.com` covers one level below `example.com`, but not `example.com` itself, so add both if you need both.\n" +
      "\n" +
      "Wildcards from an ACME CA need the DNS-01 challenge.",
  },
  chain2: { doc: "certificates#a-certificate-that-you-have", text: "Certificate in PEM format, together with the intermediate certificates. The order does not matter, the firewall sorts the chain. Without the intermediates, some clients refuse the connection." },
  key2: { doc: "certificates#a-certificate-that-you-have", text: "Private key in PEM format that belongs to the certificate, without a passphrase. The firewall checks that both match and stores the key encrypted. For a key with a passphrase, use a PKCS#12 file (.pfx, .p12)." },
  name: { doc: "certificates", text: "Name of the certificate in the configuration, which services refer to. It does not appear in the certificate itself. Empty uses a name made from the domain." },
  browsersTrustItEverywhere: { doc: "certificates#from-lets-encrypt", text: "A certificate from a public CA through ACME, such as Let's Encrypt. All browsers and operating systems trust it. It needs public DNS names and proof that you control them, and renews automatically." },
  forNamesAndAddressesIn: { doc: "certificates#an-authority-of-your-own", text: "The internal CA of this firewall signs the certificate. For private names and IP addresses, such as `nas.home.arpa` or `192.168.1.5`. Clients trust it once the CA certificate is installed on them. Renews automatically." },
  fromYourCompanyOrAnother: { doc: "certificates#a-certificate-that-you-have", text: "Import an existing certificate with its private key, as PEM or PKCS#12. The firewall cannot renew it, and sends a notification 30, 7 and 1 days before it expires." },
  youDownloadASigningRequest: { doc: "certificates#a-signing-request-for-your-company", text: "The firewall generates the private key, which never leaves it, and a certificate signing request (CSR). Your CA signs the CSR, and you import the result. Until then, services present a self-signed certificate." },
  forTestsEveryDevice: { doc: "certificates", text: "Signed with its own key, so no client trusts it and every browser shows a warning. Only for tests. Renews automatically." },
  whatPeopleTypeToGet: { doc: "certificates#an-authority-of-your-own", text: "Hostnames and IP addresses that clients use to connect. They become the subject alternative names (SAN). A client refuses the certificate if the name it connects to is not among them." },
  authority: { doc: "certificates#other-acme-authorities", text: "ACME CA that issues this certificate. Empty uses the default CA." },
  by: { doc: "certificates#an-authority-of-your-own", text: "Internal CA that signs this certificate. Clients have to trust this CA. A new one is generated if you have none yet." },
  theFirewallAddsItAt: { doc: "certificates#from-lets-encrypt", text: "DNS-01 challenge: the firewall creates a TXT record `_acme-challenge` through the API of your DNS provider, and removes it afterwards. It works for every name, needs no open port, and is the only way to get a wildcard certificate." },
  theAuthorityConnectsToThis: { doc: "certificates#from-lets-encrypt", text: "HTTP-01 challenge: the CA connects to TCP port 80 of this firewall. The names have to resolve to its public address already. No policy is needed. Not possible for wildcards." },
  theSameForConnectionsWhere: { doc: "certificates#from-lets-encrypt", text: "TLS-ALPN-01 challenge: the CA connects to TCP port 443 of this firewall. For internet connections where the ISP blocks port 80. Published services on port 443 keep working during the check. Not possible for wildcards." },
  dnsAccount: { doc: "certificates#dns-providers", text: "DNS provider account that creates the record for the DNS-01 challenge. It has to manage the zone of every name in the certificate." },
  provider2: { doc: "certificates#dns-providers", text: "Provider that hosts the DNS zone of the domain. Check the name servers (NS records) of the domain if you are not sure, as it can be another company than the registrar." },
  zone: { doc: "certificates#from-lets-encrypt", text: "External zone in which the CA connects to the firewall, usually the one of the internet connection. The firewall opens the port for the challenge itself, so no policy is needed." },
  selfSigned: { doc: "certificates#which-service-uses-which", text: "Certificates that the firewall generated for services without a certificate of their own. They come from its internal CA or are self-signed, so clients have to trust them. To use another certificate, open the service and choose one there." },
  challenge: { doc: "certificates#from-lets-encrypt", text: 
      "Source of the certificate, and for an ACME CA the challenge that proves control of the names:\n" +
      "- DNS-01: a TXT record at the DNS provider. Required for wildcards\n" +
      "- HTTP-01: the CA connects to port 80\n" +
      "- TLS-ALPN-01: the CA connects to port 443\n" +
      "- Internal CA, external CA with a CSR, imported, or self-signed",
  },
  authority2: { doc: "certificates#other-acme-authorities", text: "ACME CA that issues and renews this certificate. Empty uses the default CA. A change takes effect at the next renewal." },
  authority3: { doc: "certificates#an-authority-of-your-own", text: "Internal CA that signs this certificate. Clients have to trust it." },
  zone2: { doc: "certificates#from-lets-encrypt", text: "External zone in which the CA connects for the HTTP-01 or TLS-ALPN-01 challenge. All names have to resolve to the address of the firewall in that zone." },
  dnsAccount2: { doc: "certificates#dns-providers", text: "DNS provider account that creates the record for the DNS-01 challenge." },
  theCertificateThatTheyMade: { doc: "certificates#a-signing-request-for-your-company", text: "The signed certificate from your CA in PEM format, with its intermediate certificates. It has to belong to the CSR of this entry, because the private key was made with it." },
  profile: { doc: "certificates#other-acme-authorities", text: "ACME certificate profile, if the CA offers several. Let's Encrypt has for example `shortlived`, for certificates of about six days, which IP addresses need. Empty uses the default of the CA." },
  preferredChain: { doc: "certificates#other-acme-authorities", text: "Common name of the root CA that the chain should lead to, if the CA offers alternative chains, such as `ISRG Root X1`. Only needed for old clients that do not know the default root. Empty uses the default chain." },
} satisfies Record<string, Topic>;
