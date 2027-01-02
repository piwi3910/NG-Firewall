# How it works

| Part | Where |
| --- | --- |
| API specification, the source of the server, client and command line syntax | [`api/openapi.yaml`](https://github.com/azrtydxb/Kuvryn-Guard/blob/main/api/openapi.yaml) |
| Control service: draft, checks, commit, rollback | `cmd/kvguardd`, `internal/engine` |
| nftables rules and service configuration | `internal/render`, `internal/system` |
| RADIUS server for 802.1X accounts: settings, and who joined | `internal/render/radius.go`, `internal/radius` |
| SSH bastion, and its side in the control service | `cmd/kvguard-bastion`, `internal/bastion` |
| SSL VPN portal: its page, and its side in the control service | `web/portal`, `cmd/kvguard-portal`, `internal/portal`. Sign-in and websites: `internal/visitors` and the proxy |
| Captive portal: the page, vouchers and who is signed in | `internal/guests` |
| Modules and containers | `internal/platform`, `cmd/ngfw-cni`, `packaging/modules` |
| App catalogue | `internal/catalog`, and the apps in [a repository of their own](https://github.com/azrtydxb/Kuvryn-Guard-Apps) |
| SD-WAN: measuring lines and choosing between them | `internal/sdwan` |
| Acceleration of connections between sites | `internal/accelerate`, `cmd/kvguard-accelerate` |
| Proxy that devices can be set to use | `internal/forward`, `cmd/kvguard-forward` |
| Signatures of intrusion prevention | `internal/ips` |
| DNS filter: its settings, zones, what it did, and the screens of Nexora | `internal/dnsfilter` |
| Malware scanning | `internal/malware`, in the proxy of SSL inspection |
| AI gateway: its settings, usage, and who asks | `internal/aigateway`, `cmd/kvguard-ai-gateway` |
| Clock: receivers, pulses and how chrony is doing | `internal/clock` |
| SSL inspection (decryption) | `internal/decrypt`, `cmd/kvguard-decrypt` |
| Ready-made threat lists, early drop and what was blocked | `internal/feeds`, `internal/threats` |
| Apps and how to recognize them | `internal/apps`, `internal/classify`, `cmd/kvguard-apps` |
| Web filters and their lists | `internal/websites`, `internal/render/apps.go`, judged in `cmd/kvguard-apps` and `cmd/kvguard-decrypt` |
| Log of decisions and alerts | `internal/traffic` |
| Command line | `cmd/kvguard`, `internal/cli` |
| Updates, and which system starts | `internal/update`, `cmd/kvguard-update` |
| Web interface | `web` |
| Kubernetes operator | `operator` |
| Debian package and ISO | `packaging`, `iso` |

A change goes into a draft. Committing checks it, applies it as a whole and
keeps it as a numbered version. A commit can go back by itself unless it is
confirmed in time.

The configuration itself is a text file, see [Changing the configuration](configuration.md). The
command line, the web interface, the list of [settings](reference/settings.md) and the comparison of
versions all follow the API specification, so they cannot drift apart.

## What runs where

- **On Debian itself:** the kernel with nftables and its flow table, systemd-networkd, FRRouting,
  strongSwan, WireGuard, OpenVPN, dnsmasq, HAProxy and our own programs.
- **In containers**, only when used: intrusion prevention, malware scanning, DNS filtering, the AI gateway, your own
  programs and virtual machines. See [Modules](modules.md).

Packets go through one nftables table, `inet kvguard`. Policies decide there about the first packets of a
connection, together with the classifier for apps, the inspection and the decrypting proxy when a policy
asks for them. After that, the flow table of the kernel carries the connection.

To build it yourself or add something, read
[CONTRIBUTING.md](https://github.com/azrtydxb/Kuvryn-Guard/blob/main/CONTRIBUTING.md).
