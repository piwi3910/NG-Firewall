# Central management

One firewall can manage others, in other offices, at home or in a cloud. Make
it a server and let the zone they come from in:

=== "Web interface"

    1. **Multiple firewalls › Central management**, part **Enable central management server**: enter the address where the others reach this one.
    2. **Policies and objects › Zones**: edit the zone they come from and add `central`.
    3. After the commit, **Add firewall** on the page Central management makes the code for the other one.

    ![The page Central management](images/gui/central-management/central.png)

=== "Command line"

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
  above the menu, or with `kvguard -firewall dubai`. On the firewall, `set central
  server-role viewer`, or **Restrict server permissions** on that page, limits what people at
  the server may do.
- **Share configuration.** What is in `central shared <name> config` goes to the
  firewalls you name, or to all. It is written like the rest of the
  configuration. Interfaces, zones, VRFs, users and settings of one machine cannot be
  shared. Policies refer to zones by name, so use the same names everywhere. A
  setting that you leave empty says nothing, and leaves the one of the firewall.
  `false` is different: `set central shared baseline config ips enabled false`
  turns it off everywhere. Every part that can be shared has its page in
  the web interface: choose the shared configuration above the menu. Type the
  names of zones, interfaces and users there, as they exist only on the firewalls.
- **Who wins** when a firewall has its own entry with the same name: the server,
  and then the entry cannot be changed on the firewall. Global settings override
  local ones in every part. What the firewall had itself is kept, and comes back
  when the server no longer sets it. Only if you choose `on-conflict local` for a
  shared configuration does it fill gaps and nothing more.
- **New names follow.** When the server renames something that it shares, what the
  firewalls themselves have for it, such as a policy of their own, uses the new
  name too. On a firewall with older software, change those names yourself.
- **What is global** shows on the firewall itself: in the web interface at each
  entry and on top of each page, and on the command line as a comment in `show`
  and in `show central`. Both also say what a global setting replaced.
- **The [IPAM](address-plan.md)** of the server goes to every firewall by
  itself, so no two sites use the same addresses.
- `central preview` shows what the draft would change on each firewall, and which
  one would refuse it.

=== "Web interface"

    1. **Multiple firewalls › Central management**: **Add shared configuration** and choose which firewalls get it.
    2. **Open** it. The menu then shows the pages of the shared configuration, where you add entries as usual.

    ![A shared configuration](images/gui/central-management/central!settings.png)

=== "Command line"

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

The identity of a firewall and of a server is in `/var/lib/kvguard/central.key`.
Keep a copy of the one of the server: without it every firewall has to join again.

## Join on the command line

On the firewall that the server should manage, type the code from `central invite`:

```
fw> central join CODE
```
