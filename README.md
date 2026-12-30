# NG Firewall

A next generation firewall on standard Debian 13, for amd64 and arm64. A React
web interface and a command line in the style of Cisco and Juniper both use one
API, described in [api/openapi.yaml](api/openapi.yaml).

**Status: early development.** The first milestone covers zones, policies,
shared address objects, NAT, VLANs, bridges, PPPoE, static routes, DHCP, DNS,
time, users and sign-in, services published through a reverse proxy with
automatic certificates, intrusion prevention and containers. VPN and routing
protocols come later. Do not rely on it to protect a network yet.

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

## Users and sign-in

Users, groups and devices are part of the configuration. A role says what
somebody may do on the firewall: `admin`, `operator`, `viewer` or `updater`
(dynamic objects only). A policy can name users and groups. It then applies to
their devices, and with `sign-in identify-devices` to where they are signed in.
A device is recognised by its address, which can be faked, so this is not proof
of who uses it. An unknown device never matches such a policy.

```
fw# set user ann role viewer password "a long password"
fw# set device tablet user ann mac 02:00:00:00:00:0a
fw# set policy bedtime from inside to outside user ann action reject
```

`two-factor` sets up an authenticator app, `password` changes your password and
`token add` makes a token for a program, which sends it as `Authorization: Bearer` or in `NGFW_TOKEN`. `show audit` lists who signed in and changed what.
On the console, root can always set a new password for `admin`.

One administrator with a password on the firewall always stays. Others can sign
in through a service you add under Sign-in:

- **Google and other OpenID Connect services.** The firewall needs a real domain
  name, set as the address of the web interface. In the Google Cloud console make
  an OAuth client of the type web application with the redirect address that the
  Sign-in page shows, and enter its ID and secret. Google does not send groups:
  give each user a mail address, or name your domain and a group for everyone.
- **SAML.** Enter the metadata address of the service, and give it the one that
  the Sign-in page shows.
- **LDAP and Active Directory.** `ldaps://`, or `ldap://` which switches to TLS.
  A connection without TLS is refused.
- **RADIUS.** The server must send a Message-Authenticator, because answers
  without one can be forged (CVE-2024-3596).

Somebody from outside can sign in when the configuration has a user for them
(same mail address, or for LDAP and RADIUS the same name and no password), or a
group that lists one of their outside groups. Somebody removed from the service
stays signed in until the session ends, 12 hours unless you change it.

## How it works

| Part | Where |
| --- | --- |
| API specification, the source of the server, client and command line syntax | `api/openapi.yaml` |
| Control service: draft, checks, commit, rollback | `cmd/ngfwd`, `internal/engine` |
| nftables rules and service configuration | `internal/render`, `internal/system` |
| Modules and containers | `internal/platform`, `cmd/ngfw-cni`, `packaging/modules` |
| Signatures of intrusion prevention | `internal/ips` |
| Log of decisions and alerts | `internal/traffic` |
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

## Intrusion prevention, modules and containers

Each policy that allows traffic can also look for attacks in it. `detect` raises
an alert, `block` also stops the connection:

```
fw# set ips enabled
fw# set policy guest-web ips block
fw# commit
fw> show ips
fw> show log follow
```

`set ips on-failure deny` stops the traffic of blocking policies while the engine
starts or is down. Without it, that traffic passes without inspection.

The engine, Suricata 8, is a module. Modules run in containers on K3s, a small
Kubernetes, and only while the configuration needs them. Kubernetes writes no
firewall rules, routes or addresses. The firewall starts and forwards without it.

Your own programs can run there too. Each is a device with its own address on a
bridge, and the zone of the bridge decides what it may do:

```
fw# set interface apps type bridge mode static address 192.168.50.1/24
fw# set zone apps interface apps
fw# set container web image docker.io/library/nginx:1.29 interface apps address 192.168.50.10
```

Each module is a Debian package with its image inside, so it can be updated or
taken back on its own. The packages come from `packaging/build-modules.sh`.

## Telemetry

The firewall can tell your monitoring tools what it does. Each of these is off
until you set it:

```
fw# set telemetry log-server siem host logs.example.com protocol tls
fw# set telemetry flow-collector ntop host 192.168.1.20 port 2055
fw# set telemetry open-telemetry enabled url https://collector.example.com:4318
fw# set telemetry snmp enabled zone inside user librenms password a-long-password
fw# commit
fw> show telemetry
```

- **Log servers** get syslog (RFC 5424) with fields such as
  `policy=guest-web action=deny source=192.168.20.10`. The kinds are `policy`
  for policies that log, `ips`, `system`, `audit` and `connection`, an entry with
  the traffic of each connection when it ends. The last is only sent when asked for.
- **Flow collectors** get IPFIX over UDP, with the interfaces, the bytes on the
  fast path and the addresses before and after NAT. A connection that goes on is
  reported every minute.
- **OpenTelemetry** gets measurements and, with `log`, log entries as OTLP over
  HTTP in JSON.
- **SNMP** is read-only. Version 3 users need SHA-256 and AES-128. A `community`
  turns on version 2c, which does not encrypt.
- **Prometheus** can read `https://<firewall>/api/v1/metrics` with an API token of
  the role `metrics`: `token add <user> prometheus metrics`.

A destination that is away never slows the firewall down. Entries wait in memory,
up to a limit, and `show telemetry` counts what was lost.

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before adding a feature.

Needs Go, Node.js 22 and, for the traffic tests, root on Linux with nftables,
dnsmasq, iperf3, conntrack, snmpd, snmpget, nfdump, dhclient, dig, pppd and pppoe-server.

```
make web test       # build the web interface, run the unit tests
sudo make e2e       # check real traffic between network namespaces
make deb ARCH=arm64 # build the package
```

`iso/build.sh` runs in Debian 13 on the target architecture. See
[the workflow](.github/workflows/build.yml).

## License

[Apache 2.0](LICENSE)
