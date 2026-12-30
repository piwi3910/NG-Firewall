# NG Firewall

A next generation firewall on standard Debian 13, for amd64 and arm64. A React
web interface and a command line in the style of Cisco and Juniper both use one
API, described in [api/openapi.yaml](api/openapi.yaml).

**Status: early development.** The first milestone covers zones, policies,
shared address objects, NAT, VLANs, bridges, PPPoE, static routes, DHCP, DNS,
time, users and sign-in, and services published through a reverse proxy with
automatic certificates. Intrusion prevention, VPN and routing protocols come later. Do not rely on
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

## Central management

One firewall can manage others, at home, in other locations or in a cloud. Make
it a server and let the zone they come from in:

```
fw# set central role server address central.example.com
fw# set zone outside access central
fw# commit
fw> central invite dubai
```

Type the command it prints on the other firewall, or paste it under Central
management. That firewall then keeps a connection to the server on TCP port 8444,
so it can be behind any router. Only this service is open there, not the web
interface. Both sides remember the key of the other.

- **Work on any of them** from the web interface of the server, with the choice
  above the menu, or with `ngfw -firewall dubai`. On the firewall, `set central
  server-role viewer` limits what people at the server may do.
- **Share configuration.** What is in `central shared <name> config` goes to the
  firewalls you name, or to all. It is written like the rest of the
  configuration. Interfaces, zones, users and settings of one machine cannot be
  shared. Policies refer to zones by name, so use the same names everywhere. An
  empty or false setting says nothing, and leaves the one of the firewall.
- **Who wins** when a firewall has its own entry with the same name: the server,
  and then the entry cannot be changed on the firewall. With `on-conflict local`
  the firewall wins, and the shared one only fills gaps.
- `central preview` shows what the draft would change on each firewall, and which
  one would refuse it.

```
fw# set central shared baseline all config policy no-telnet from inside to outside service telnet action reject
fw# run show central
```

The server signs what it shares. Each firewall checks it, commits it as a version
of its own and keeps it only if it can still reach the server afterwards.
Otherwise the previous version returns within two minutes. When the server is
down, everything stays in force, also after a restart, and each firewall can be
changed locally except for what the server insists on. `central leave` ends that
without the server.

The identity of a firewall and of a server is in `/var/lib/ngfw/central.key`.
Keep a copy of the one of the server: without it every firewall has to join again.

## Cluster of two firewalls

Two firewalls can work as one. When one fails, the other takes over its
addresses, and connections go on. Connect the same ports of both to the same
networks, and one spare port of each directly to the other with a cable:

```
first>  cluster create fw-1 eth3
first>  cluster invite fw-2
second> cluster join <the code it prints>
first>  show cluster
```

Both have the same configuration from then on, and you can change it on either.
The addresses of the interfaces belong to the cluster, so devices keep using the
ones they know. `Cluster` in the web interface does the same.

- **Active/backup** is the start: the first member does all the work and the other
  waits. After a repair the work stays where it is.
- **Active/active** gives the second member interfaces of its own. Traffic between
  interfaces on different members crosses the cable. With a public address for
  each member, both can use the same internet line:

  ```
  fw# set cluster member fw-2 interface guest
  fw# set cluster member fw-2 address 203.0.113.3/24
  ```

  Each still takes over everything when the other fails, so one must be able to
  carry all of it. `set cluster failback false` keeps the work where it is after
  a repair.
- **Updates**: `cluster standby fw-1` hands its work over first, and `cluster
  active fw-1` gives it back.
- A member that loses the connection on a port hands over its work if the other
  one has more working ports. When only the cable breaks, the members still see
  each other through the networks, so they do not both take the same address.

If both were changed while they could not reach each other, the one with more
changes wins, and an event tells you. The other configuration stays in the
history of its firewall.

Limits: two members, with ports of the same names and the same software version.
Lines that get their address from the provider (DHCP and PPPoE) reconnect at a
failover, which ends the connections through them. Connections through a
published service, and sign-ins to the web interface, start again. A draft
that is not committed stays on its firewall.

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

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before adding a feature.

Needs Go, Node.js 22 and, for the traffic tests, root on Linux with nftables,
dnsmasq, iperf3, conntrack, dhclient, dig, pppd and pppoe-server.

```
make web test       # build the web interface, run the unit tests
sudo make e2e       # check real traffic between network namespaces
make deb ARCH=arm64 # build the package
```

`iso/build.sh` runs in Debian 13 on the target architecture. See
[the workflow](.github/workflows/build.yml).

## License

[Apache 2.0](LICENSE)
