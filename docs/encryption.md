# Encryption

The firewall uses strong encryption by itself. Two defaults are weaker, and the firewall says so: IPsec remote
access also accepts what the VPN clients in Windows and phones need, and load balancers and portal websites speak
HTTP with their servers until you choose TLS. Older equipment sometimes needs something weaker. You can still
choose that, and the firewall then warns:

- in the form, below the setting, as soon as you choose it
- on the command line, right after `set`
- before a commit, in **Review and commit** and with `commit check`
- under **Protection › Security posture**, for as long as it stays

What is common and acceptable for now gets a note instead of a warning, and has low importance.

It is only a warning. An update never changes such a setting, so nothing that works today stops. What is already
configured shows up under Security posture.

=== "Web interface"

    1. Open **System › Backups** and add a destination with the protocol FTP.
    2. The warning below the protocol says what is wrong and what to use instead.

    ![A warning below the protocol](images/gui/encryption/backups+nas.png)

=== "Command line"

    ```
    fw> configure
    fw# set backup nas type ftp server nas.example.com username firewall password secret file-password "a long passphrase"
    fw# commit check
    fw> show security-check
    ```

Before the commit, the warning shows again:

![A warning before the commit](images/gui/encryption/_commit.png)

If it has to stay, [accept the finding](security-check.md#accept-a-finding) with a reason. It then no longer lowers
the score.

## What the firewall uses itself

| Connection | Encryption |
| --- | --- |
| Web interface, API, captive portal, published websites, SSL VPN portal | TLS 1.2 and 1.3. With TLS 1.2 only ECDHE with AES-GCM or ChaCha20-Poly1305 |
| Cluster members, central management | TLS 1.3 with certificates that both sides check |
| SSH | Post-quantum or Curve25519 key exchange, AES-GCM, ChaCha20-Poly1305 or AES-CTR |
| IPsec between sites | IKEv2 with AES-GCM and elliptic curves, with ML-KEM where the other side has it |
| WireGuard, OpenVPN server | ChaCha20-Poly1305, and AES-GCM or ChaCha20-Poly1305 |
| Mail, LDAP, log servers and other services with TLS | TLS 1.2 or newer. An LDAP password is never sent without TLS |
| Wi-Fi | WPA2 and WPA3 with AES-CCMP. WEP, WPA and TKIP do not exist here |

None of these takes TLS 1.0 or 1.1, SSL, RC4 or 3DES.

## What gives a warning

What counts as weak follows the transition plan of NIST
([SP 800-131A](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)), which for example ends SHA-1 and keys with a
strength of 112 bits after 2030, and the rule that no password or content should travel in cleartext. Settings of
something that is disabled give no warning.

| Where | Setting | Value | Why, and what to use |
| --- | --- | --- | --- |
| Tunnel | `interfaces.tunnel.remote` | a host on the internet, GRE, IPIP, VXLAN, GENEVE and L2TP | This type of tunnel has no encryption, and its remote endpoint is on the internet. Use WireGuard or IPsec, or run this tunnel inside one of them. |
| Wi-Fi network | `interfaces.wifi.security` | `open` | An open network has no encryption. Everybody nearby can read its traffic. Use WPA3, or WPA2/WPA3 for older devices. |
| IPsec tunnel | `interfaces.ipsec.encryption` | `compatible` | It also accepts AES-CBC and the 2048-bit Diffie-Hellman group 14, which NIST accepts only until 2030. Choose strong proposals once the other side supports AES-GCM and elliptic curves. |
| IPsec remote access | `interfaces.ipsec.encryption` | not set, or `compatible` (a note) | It also accepts AES-CBC and the 2048-bit Diffie-Hellman group 14, for the VPN clients of Windows and phones. NIST accepts group 14 only until 2030. Choose strong proposals if all clients support AES-GCM and elliptic curves. |
| OpenVPN client | `interfaces.openvpn.ciphers` | `aes-256-cbc`, `aes-192-cbc`, `aes-128-cbc` | AES-CBC is a legacy cipher of OpenVPN without authenticated encryption. Use AES-GCM or ChaCha20-Poly1305 once the server supports it. |
| OpenVPN client | `interfaces.openvpn.digest` | `sha1` | SHA-1 is deprecated. Use SHA-256 or longer once the server has the same. |
| OpenVPN client | `interfaces.openvpn.anyCertificate` | `true` | The server is not authenticated properly. Another client of that VPN can pretend to be the server. Ask for a server certificate with the extended key usage for servers, and turn this off. |
| Tailscale interface | `interfaces.tailscale.serverUrl` | `http://` to a host on the internet | HTTP has no encryption. Use an https address. |
| ngrok endpoint | `interfaces.ngrok.endpoints.protocol` | `https-no-verify` | The certificate of the server is not verified, so another machine can pretend to be it. Give the server a certificate for its host name and verify it. |
| Authentication server | `signIn.providers.type` | `radius` with a server of its own | RADIUS over UDP protects passwords only with MD5. Use LDAPS, SAML or OpenID Connect, or reach the server only over a trusted network or a VPN. |
| RADIUS server | `radiusServers.address` | a host on the internet, over UDP | RADIUS over UDP protects passwords only with MD5, and the server is on the internet. Use TLS (RadSec), or reach the server through a VPN. |
| RADIUS server | `radiusServers.transport` | not set, or `udp` (a note) | RADIUS over UDP protects passwords only with MD5. Use TLS (RadSec) for sign-in if the server supports it, or keep the server in a trusted network. |
| Proxy | `proxy.signIn` | `true` | Devices send the name and password to the proxy in cleartext. Use this only in networks you trust, or match policies by device. |
| Captive portal | `guestAccess.certificate` | none chosen | The page uses HTTP, so vouchers travel in cleartext. Choose a certificate. |
| Policy | `policies.sendTo.mode` | `http://` | HTTP has no encryption. Everybody on the way can read and change the pages. Use HTTPS with a certificate. |
| Reverse proxy | `reverseProxies.mode` | `http://` | HTTP has no encryption. Everybody on the way can read and change the pages. Use HTTPS with a certificate. |
| Load balancer | `serverPools.serverTls` | none, with a server on the internet | The firewall sends requests to a server on the internet without encryption. Everybody on the way can read and change them. Use TLS with certificate verification, or reach the server through a VPN. |
| Load balancer | `serverPools.serverTls` | none (a note) | The firewall sends requests to the servers without encryption. Use TLS if the servers support it, or keep them in a network that you trust. |
| Load balancer | `serverPools.serverTls` | `no-verify` | The certificate of the servers is not verified, so another machine can pretend to be one. Give the servers a certificate for their host name and verify it. |
| Portal website | `portalApps.serverTls` | none, to a host on the internet | The firewall sends requests to a server on the internet without encryption. Everybody on the way can read and change them. Use TLS with certificate verification, or reach the server through a VPN. |
| Portal website | `portalApps.serverTls` | none (a note) | The firewall sends requests to the server without encryption. Use TLS if the server supports it, or keep it in a network that you trust. |
| Portal website | `portalApps.serverTls` | `no-verify` | The certificate of the server is not verified, so another machine can pretend to be it. Give the server a certificate for its host name and verify it. |
| Portal remote desktop | `portalApps.withoutNla` | `true`, RDP | Without NLA nothing proves which computer answers, and everybody who takes over its address gets the password. Turn on NLA on the computer, and turn this off. |
| Portal remote desktop | `portalApps.kind` | `vnc`, to a host on the internet | VNC has no encryption between the firewall and the computer, which is on the internet. Everybody on the way can see the screen and what is typed. Use RDP with NLA, or reach the computer through a VPN. |
| Portal remote desktop | `portalApps.kind` | `vnc` | VNC has no encryption between the firewall and the computer. Use RDP with NLA, or keep the computer in a network that you trust. |
| SNMP agent | `telemetry.snmp.community` | any | SNMPv2c sends the community and all data in cleartext. Use SNMPv3 users. |
| Log server | `telemetry.logServers.protocol` | `tcp`, `udp` | Log entries travel in cleartext. Use TLS. |
| Flow collector | `telemetry.flowCollectors.host` | a host on the internet | IPFIX has no encryption, and the collector is on the internet. Reach the collector through a VPN. |
| OpenTelemetry export | `telemetry.openTelemetry.url` | `http://` | HTTP has no encryption. Use an https address. |
| Controller | `controllers.key` | any, SNMP without a user | SNMPv2c sends the community and all data in cleartext. Use a user of SNMPv3 with SHA and AES. |
| UPS | `ups.snmpVersion` | `v1`, `v2c` | SNMPv1 and SNMPv2c send the community and all data in cleartext. Use SNMPv3. |
| UPS | `ups.authentication` | `md5` | MD5 is broken. Use SHA-256, or SHA if the network card has nothing newer. |
| UPS | `ups.encryption` | `none`, `des` | DES is broken, and without a privacy protocol everything travels in cleartext. Use AES. |
| NTP key | `timeKeys.type` | `md5`, `sha1` | MD5 and SHA-1 are outdated for signing time. Use SHA-256, or NTS. |
| Mail server | `alerts.security` | `none`, email | Notifications travel in cleartext. Use STARTTLS or TLS. |
| Notification channel | `alerts.url` | `http://` | HTTP has no encryption. Use an https address. |
| Webhook | `actions.url` | `http://` | HTTP has no encryption. Use an https address. |
| Backup destination | `backups.type` | `ftp` | FTP sends the password and the copies in cleartext. Use SFTP or FTPS. |
| Backup destination | `backups.type` | `nfs`, `smb`, unless the entire file is encrypted | The connection can be without encryption, and the copies can be read except for the secrets in them. Encrypt the entire file, or use SFTP. |
| Backup destination | `backups.url` | `http://` | HTTP has no encryption. Use an https address. |
| Backup destination | `workloadBackup.destinations.type` | `ftp` | FTP sends the password in cleartext. Use SFTP or FTPS. |
| Backup destination | `workloadBackup.destinations.url` | `http://` | HTTP has no encryption. Use an https address. |
| Dynamic DNS | `dynamicDns.url` | `http://` | HTTP has no encryption, and the request can carry the password. Use an https address. |
| DNS upstream | `dnsFilter.upstreams.address` | a host on the internet, with UDP or TCP | DNS over UDP and TCP has no encryption. Everybody on the way can read and change the answers. Use DNS over TLS or DNS over HTTPS. |
| DNS list | `dnsFilter.lists.url` | `http://` | HTTP has no encryption. Somebody on the way can change the list. Use an https address. |
| Address feed | `addresses.url` | `http://` | HTTP has no encryption. Somebody on the way can change the list. Use an https address. |
| Signature source | `ips.sources.url` | `http://` | HTTP has no encryption. Somebody on the way can change the signatures. Use an https address. |
| AI provider | `aiGateway.providers.address` | `http://` to a host on the internet | HTTP has no encryption. Everybody on the way can read the key and the prompts. Use an https address. |
| MCP server | `aiGateway.toolServers.address` | `http://` to a host on the internet | HTTP has no encryption. Everybody on the way can read the key and the data. Use an https address. |
| Storage profile | `storageProfiles.encryption` | `off` | The files travel in cleartext. Require encryption, which needs SMB 3. |
| Storage profile | `storageProfiles.serverTls` | `no-verify` | The certificate of TrueNAS is not verified. Another machine can pretend to be it and read the API key. Add the certificate of TrueNAS to the profile and verify it. |
| Storage profile | `storageProfiles.type` | `nfs`, `iscsi`, `nvme-tcp` | NFS, iSCSI and NVMe over TCP have no encryption. Use a network of its own for storage, or SMB with encryption. |

Uploaded certificates also get a warning under Security posture when they have an RSA key below 2048 bits or a
signature with SHA-1 or MD5.

Whether a host is on the internet is judged by its address or name. Private addresses, names without a dot, and
names that end in `.local`, `.lan`, `.internal` or `.home.arpa` count as inside.

## Limits

- Passwords of BGP, OSPF, IS-IS and RIP use MD5, because the routing software offers nothing better for all of them.
  They are still better than none, so there is no warning.
- The 802.1X accounts take TLS 1.2 with older cipher suites too, for devices such as printers.
- A load balancer only counts as unencrypted when the firewall reads the traffic, for the modes `https`, `http` and
  `tls` and for reverse proxies. With `tcp` and `tls-passthrough` it cannot know what the client and the server do.
- Containers and virtual machines on the firewall itself get no note, because their traffic does not leave it. For a
  Kubernetes cluster there is a note, but no stronger warning if its nodes are on the internet.
- SSL inspection talks to each server on the internet with what that server offers, from TLS 1.2 on.
- The firewall does not test the other side. A server that offers weak encryption gets no warning unless a setting
  here allows it.
