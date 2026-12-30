# NG Firewall

A next generation firewall on standard Debian 13, for amd64 and arm64. A React
web interface and a command line in the style of Cisco and Juniper both use one
API, described in [api/openapi.yaml](api/openapi.yaml).

**Status: early development.** The first milestone covers zones, policies,
shared address objects, NAT, VLANs, bridges, PPPoE, static routes, DHCP, DNS and
time, plus VPN with WireGuard and IPsec. Intrusion prevention and routing
protocols come later. Do not rely on
it to protect a network yet.

## Try it

Each [build](https://github.com/piwi3910/NG-Firewall/actions) makes an installer
ISO for both processors. Write it to a USB stick or start a virtual machine with
it. **It erases the disk you choose.** Installing needs no internet.

1. The machine needs UEFI or BIOS (amd64), two network ports, 2 GB of memory and
   an 8 GB disk.
2. The first port faces the internet and uses DHCP. The second serves
   192.168.1.0/24. With one port, that port is the inside.
3. After the restart the screen shows the address of the web interface and a
   setup code for the first sign-in.

Sign in on the console as root and type `ngfw` for the command line:

```
fw> configure
fw# set zone guest interface eth2
fw# set policy guest-web from guest to outside service web action allow
fw# show | compare
fw# commit confirmed 5
fw# confirm
```

## How it works

| Part | Where |
| --- | --- |
| API specification, the source of the server, client and command line syntax | `api/openapi.yaml` |
| Control service: draft, checks, commit, rollback | `cmd/ngfwd`, `internal/engine` |
| nftables rules and service configuration | `internal/render`, `internal/system` |
| Command line | `cmd/ngfw`, `internal/cli` |
| Web interface | `web` |
| Debian package and ISO | `packaging`, `iso` |

A change goes into a draft. Committing checks it, applies it as a whole and
keeps it as a numbered version. A commit can go back by itself unless it is
confirmed in time.

The configuration of a firewall is a text file, `/etc/ngfw/ngfw.conf`, in the
form that `show configuration` prints. Copy it off to keep it safe. To use a
copied or edited file, put it there and run `systemctl restart ngfwd`, or type
`load <file>` in configuration mode to look at the difference first. A file with
a mistake is set aside and the last good configuration stays in force. Passwords
in it are encrypted with `/var/lib/ngfw/secret.key`, which stays on the firewall.

## VPN

A tunnel is an interface. Put it in a zone, and policies decide what may pass.

| | WireGuard | IPsec (IKEv2) |
| --- | --- | --- |
| Another firewall | a peer with its public key and networks | role `site`, with a shared secret |
| People | a peer per device, with a file for the WireGuard app | role `users`, with the VPN client built into their system |

```
fw# set interface vpn0 type wireguard mode static address 10.8.0.1/24
fw# set interface vpn0 wireguard listen-port 51820 public-address vpn.example.com
fw# set zone vpn interface vpn0
fw# set policy vpn-inside from vpn to inside action allow
fw# vpn-client vpn0 anna-phone user anna
fw# commit
```

- The firewall makes its own keys. `show vpn` lists the tunnels and its public
  keys. What `vpn-client` prints for a device is shown only once.
- A device can belong to a user. Policies can then name that user, and a
  disabled user cannot connect. The VPN password of an IPsec device is its own,
  not the one of the user.
- IPsec devices must trust the certificate of the firewall:
  `show vpn-certificate`, or the button on the VPN page. Windows only offers old
  algorithms by itself. Set strong ones with `Set-VpnConnectionIPsecConfiguration`.
- `set interface ts0 type tailscale mode none` joins a Tailscale network, or one
  with a coordination server of your own such as Headscale. Without an auth key,
  `show vpn` and the VPN page show where to sign in. Its traffic passes the
  policies of the firewall as well as the rules of that network. It is slower
  than the other two, because it does not run in the kernel.
- `set interface cf0 type cloudflared` with a token publishes services through a
  Cloudflare Tunnel. The program is treated like a machine of its own: its zone
  needs access to DNS, a policy to the internet, and one to each service.
- Networks behind a peer or site get a route by themselves, except 0.0.0.0/0.

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before adding a feature.

Needs Go, Node.js 22 and, for the traffic tests, root on Linux with nftables,
dnsmasq, wireguard-tools, strongSwan, iperf3, conntrack, dhclient, dig, pppd and pppoe-server.

```
make web test       # build the web interface, run the unit tests
sudo make e2e       # check real traffic between network namespaces
make deb ARCH=arm64 # build the package
```

`iso/build.sh` runs in Debian 13 on the target architecture. See
[the workflow](.github/workflows/build.yml).

## License

[Apache 2.0](LICENSE)
