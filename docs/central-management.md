# Central management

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
  configuration. Interfaces, zones, VRFs, users and settings of one machine cannot be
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
