# Adding a feature

One configuration drives everything. A feature is a section of that
configuration, the files made from it, and a page to edit it. Work through these
places in order, and give the feature its own file wherever a list says so.

A feature is complete when it is in the API, the web interface, the command line and the
documentation. `make test` compares them (`internal/cli/everywhere_test.go`) and fails for
each operation, setting, choice, command or page that is missing in one of them. What does not
belong everywhere goes into `not-needed` in `internal/cli/testdata/everywhere.yaml`, with the reason.
`missing` there has what was left out before this check existed. It only gets shorter. The check
finds names, it does not know whether a page makes sense, so look at it yourself.

## 1. Configuration: `api/openapi.yaml`

Add a schema and an optional property to `Config`. Existing configurations must
stay valid, so do not rename or remove anything, and make new fields optional or
give them a `default`. A feature that is absent or disabled must use no memory
and start nothing.

The command line and the configuration file follow from the schema:

| Key | Meaning |
| --- | --- |
| `x-cli-name` | The word in the command line. Use the singular for lists |
| `x-cli-key` | The property that identifies an entry of a list |
| `x-cli-ordered` | The order of the entries matters |
| `x-ref` | The lists whose names are allowed, for completion, renaming and where something is used. Never leave it out |
| `x-object` | `address`, `network` or `host`: the name of an address object can stand for the typed value. `model.Effective` puts the addresses in, so features only see those |
| `x-cli-values` | Other words to offer besides those names |
| `x-cli-omit` | Next to a `$ref`: properties to leave out here, such as `zones` or `routing.routerId` |
| `format: password` | A secret. It is masked in the API, encrypted in the file and kept when a client sends the mask back. No other code is needed |

Refer to addresses through address objects, so dynamic objects work everywhere.
Use zones, not interface names, to say who may do something.

Every entry of a list needs `uuid: { $ref: '#/components/schemas/Uuid' }`. Settings hold names, and the uuid says
which entry is still the same one under a new name: `model.Link` then changes everything that names it, for every
way a configuration comes in. A test fails when a list lacks it, or a setting lacks its `x-ref`. A reference inside a
longer text, such as `provider/model`, goes into `eachReference` in `internal/model/link.go`. A feature that keeps
files or state under a name registers with `engine.OnRename` in `cmd/kvguardd/main.go` and moves them. Leave uuids out
of generated files and of digests with `schema.TakeIDs`, so a new one does not restart a service.

Run `make generate`. **Never merge `internal/api/api.gen.go` or
`web/src/schema.d.ts` by hand:** resolve `api/openapi.yaml`, then generate again.

## 2. Checks: `internal/model/<feature>.go`

Write `func (v *checker) <feature>()` and add it to `features` in `validate.go`.
Report each mistake with the path of the field and a sentence that says what to
do. Everything that would make a generated file invalid must be caught here,
because the values end up in files read by programs that run as root.

Weak or missing encryption is never a default. A setting that allows it, because the other side can be old, gets an
entry in `internal/model/weak.json` and a line in `docs/encryption.md`. The form, the command line, the commit and the
security check then warn by themselves. Use `note` for what is common and fine for now. A form outside of `Editor` and
`Section` needs `PartOf` from `form.tsx` around its inputs. Our own TLS servers use `strong.Server`.

Subnets and allocations of the address plan are names that stand for addresses.
`model.Effective` replaces them, adds them to the address objects and fills in what
follows from them. The checks, `internal/render` and the followers of the engine get
the result. Code that reads the configuration for a status page calls
`engine.Effective()`, and code that changes it works on the stored one.

What happens at set times takes time ranges: a list `during` with `x-ref: [timeRanges]`, checked in `times()` in
`internal/model/times.go`. `model.Holds` tells whether one holds now, and `model.Around` when the last one began and the next
one begins. In the web interface, take the options `timeRanges` from `policy.tsx`. Do not add days or dates of your own.

What needs hardware that not every machine has gets a name in `Capability`, a look at the machine in
`Capabilities` and a check in `Lacks`, both in `internal/hardware/abilities.go`. What a Wi-Fi card can do is in
`internal/wifi/lacks.go`. The engine refuses such a setting
only when it is new, so one that is in force, restored or shared stays and is shown as missing. What cannot be found out
counts as available. Leave it out of the web interface with `useHardware().can(...)`, or `needs` of a page in `main.tsx`,
unless it is set already, and out of the command line in `needed` in `internal/cli/capabilities.go`.

## 3. Files and services: `internal/render/<feature>.go`

Write a function that only looks at its input, and add it to `features` in
`features.go`. It adds to `Rendered`:

- `Files`: below `GeneratedDir`, or with our prefix below `NetworkDir`. Files no
  longer generated are removed. Give files with secrets mode `0600`.
- `Units`: systemd units with the files they read. They are started, restarted
  when a file changes and stopped when no longer listed. Give a `Check` command when the program can
  test a configuration file, so a bad one is refused before a commit, and set
  `Reload` when it can read a changed file without dropping connections. `First` starts it before the
  new rules load, for rules that would decide differently without it. Do not enable them in
  the package. `Optional` is for modules that report their own state: a commit does
  not wait for it, and goes on when it does not start. Put unit files in `packaging/units` and
  restrict what they may do.

Rules that let traffic reach the firewall itself go in `inputRules`. In the
input and forward chains an interface in a VRF shows as `meta sdifname`, not
`iifname`, so write the match with `from()` in `internal/render/vrf.go`. Traffic
through the firewall is only ever allowed by a policy between zones. Do not add
a second nftables table that decides about traffic, and do not let another
program write to the table `inet kvguard`.

Connection and packet marks are shared, so always set them with a mask:

| Bits | Used by |
| --- | --- |
| `0xff000000` | Policy routing and SD-WAN, with rule priorities 500 to 999, 32700, 32701 and 32770 |
| `0x00000fff` | The tag of a connection, on the connection mark. Packets use these bits for other things |
| `0x00070000` | Inspection |
| `0x00487000` | The bandwidth of a connection, on the connection mark only. All bits set: ask the policies again |
| `0x00400000` | Packets between the two halves of the decrypting proxy, with rule priority 400 and conntrack zone 1 |
| `0x00300000` | Whether the app of a connection is known |
| `0x00003fff` | On packets only: the app of a packet on its way through the forward chain |
| `0x00808000` | Acceleration between sites, on connections and packets, with rule priorities 401 and 410 and conntrack zone 2 |
| `0x7f000000` | Within the bits of policy routing: packets that answer the proxy for devices, with rule priority 402 and conntrack zone 3. No way out gets this number |
| `0x00004000` | Packets between two accelerating firewalls |
| `0x00080000` | Packets of the Tailscale service itself, with rule priorities 5200 to 5299 |

The hash of a packet (`skb->hash`) is the only thing that WireGuard keeps. On packets in tunnels between sites its lowest 16 bits
hold their DSCP, see `internal/sdwan/class.go`.

SD-WAN changes the chains `steer_...`, `route_moved` and `route_dead` and the routes with protocol
201 while the firewall runs, without a commit. Do not write to them.

Connection labels (`ct label`) belong to decryption. They say which policies match
until the app is known.

A feature that needs to know about every configuration, for example to request
certificates, passes a `Follower` to `engine.Open`.

A change that has to work at once, without a commit by a person, goes through
`engine.Change`. It leaves other edits in the draft alone.

What a service writes to the system journal is in the log by itself, once `ofUnit` in `internal/traffic/parts.go` says
which part of the log its unit belongs to. A new kind of event goes in `ofEvent` there, and a new part in `LogPart` in
`api/openapi.yaml`. Never write passwords, keys or contents.

Something an administrator may want to know goes through `events.Publish`, which
feeds alerts and the event list. A feature that watches something should offer it
as a kind of monitor, and what it can do as a kind of action, if that fits.

Two firewalls can be a cluster with the same configuration. Think of the member
that has no work now:

- A unit without a mark runs on both members. That is right for what works by
  itself on each, such as DNS, time or inspection.
- Set `Unit.Interface` on a unit that works for one interface, such as a dial-in
  or a tunnel. Only the member that serves this interface runs it. Set
  `Unit.Leader` when it works for the whole firewall and only one may run, such
  as a routing protocol.
- What only one firewall in the world may do inside `kvguardd`, such as requesting a
  certificate or reporting to a server, asks `cluster.Manager.Active` first, with
  the interface it is about or without one.
- What runs in the background with the configuration gets it from `engine.Here`,
  or is an `engine.Local`. Add to `Place` in `internal/cluster/manager.go` what
  must be missing there on a member that does not serve an interface, such as a
  container with an address in its network.
- Files a feature makes itself, such as keys, must be on both members. Add them
  to `kept` in `internal/cluster/link.go`. The first member gives them to the
  other, so a feature with such files for an interface belongs to the first one.
- `internal/cluster` places addresses and routes in a cluster, not
  systemd-networkd. Routes go into `ClusterPlanFile` in `internal/render`. Only
  what a provider decides stays with systemd-networkd.
- A mark on a connection goes to the other member. It must mean the same there,
  so derive it from the configuration and not from an order of events.

**What the user runs is never trusted.** A new setting for containers or machines, a key of the catalogue or an import must not give an app a
way into the firewall: no privileged mode, capability, host network, host user or directory of the firewall, and always a limit. `TestNothingOpensTheFirewall`
fails for a part of a pod that nobody judged, `guard` in `internal/platform/fortress.go` makes Kubernetes refuse it, and `test/machines` attacks the
firewall from a container. When an app really needs more, give exactly that, off by default, with a warning in the form and an entry in `internal/review/checks.go`.

A new interface type must work as a zone member. Check that traffic through it
is still filtered, also when the fast path carries it.

After changing `go.mod`, run `make generate`: the Kubernetes operator in `operator`
is a module of its own that follows it.

New Debian packages go in `Depends` in `packaging/build-deb.sh`. The ISO picks
them up from there. Installing must work without internet.

Most updates go into the running system and must not interrupt traffic, see `internal/update/live.go`:

- Services whose program or unit file changed start again. A daemon that holds connections of
  others is a program of its own, not a part of `kvguardd`, and does not contain the version, so that it
  stays the same file while its code does.
- When `kvguardd` starts, it writes all generated files again. A changed file restarts its service, and a
  changed `.netdev` file makes the interface again. So do not change what is written for a
  configuration without a reason.
- A maintainer script leaves services alone when `KVGUARD_LIVE` is set.
- Files that count for the start of the machine are in `startFiles`. A change of one needs a restart.
  Add yours there.
- A directory that each system has for itself goes in `own` in `internal/update/disk.go`. Firewalls that
  are installed already get it with the update or at the next start.
- A newer version of a package in `Depends` needs a restart as well, a new package does not.

An update with a restart installs the package in a copy of the system that does not run, without
network and disks. Maintainer scripts must work there: check for
`/run/systemd/system` before talking to systemd. After an undone update an older
version runs again, so everything outside `/var/lib/kvguard` goes back too. Data of the
user that must not go back, such as recordings, gets an entry in `shared` in
`internal/update/disk.go`. A service with a database, or with many files that change, needs
an entry in `own` there, because an update copies the rest of the system while it runs.

`/usr` and `/boot` are read-only on a running firewall, so a service writes only below
`/etc/kvguard`, `/var`, and `/run`. Programs with the setuid bit lose it, and new packages
that only serve a person at the keyboard are not welcome: see `packaging/files/harden`.

## 4. State: `api/openapi.yaml` and `internal/server/<feature>.go`

What is happening now, such as connected peers, is a `GET` below `/status`. It is
never part of the configuration. Add a `show` command in `internal/cli`. The terminal of the web
interface runs these commands inside `kvguardd`, so they reach the firewall only through the API and open
files only with `openFile`.

The assistant gets the text of the page that is open. Put `data-private` on an
element that shows a key, code or password, and it is left out.

**System › API** documents every operation from `api/openapi.yaml`, and lets people try it. So an operation needs a `summary`,
one of the `tags` at the top of the file, and a `description` for each parameter: a test checks that. Describe what a
name alone does not say, such as units. Who may use it comes from `access.go` by itself, see `internal/server/apidoc.go`.

If the assistant should be able to look at it, add it to `UseAssistant` in
`internal/server/assistant.go`. The assistant may only propose changes to the
parts listed in `changeable` in `internal/assistant/propose.go`. Leave out what
decides who manages the firewall or where secrets go. Never give the assistant a
function that changes or sends something.

## 5. Web interface: `web/src/pages/<feature>.tsx`

Lists use `CollectionPage`, see `collections.tsx`. Add the page to `main.tsx`.
Labels, options, columns and statuses have the technical term that network engineers know from other firewalls or
the RFC, such as Base DN, Round robin, Idle timeout (minutes) or DNS-01 challenge, with the unit in brackets. They
never explain: that goes in the help behind the question mark. What happens without an engine is Fail open or Fail closed, and
entries that are switched off are Disabled.

The same pages also edit the configurations that a central server shares. Give a
menu entry `share: true` if its section makes sense on several firewalls and the
page needs no state of one of them. Read and write through `useDraft`, `useEdit`
and `client` from `api.ts`, never with addresses of your own, and the page also
works on managed firewalls. Properties of `Config` that belong to one machine go in
`x-cli-omit` of `SharedConfig`.

The look is the Azrty Design System, in the Operate colour, dark unless the user
chooses light. Pages get it from the shared parts and never import `src/azrty`:

- `ui.tsx`: `PageHead`, `Panel`, `Table` with `Cell`, `Dialog`, `Choice`, `Notice`, `Tag`,
  `Button`, `IconButton`, `Check`. A page has one `look="main"` button. `danger`
  is for what cannot be undone.
- Heights: buttons, switches between views, inputs and menus take theirs from `--control` in `index.css`, so they always
  fit next to each other. Never set a height or a vertical padding on one. Rows of small controls get `compact` on each
  control or around them. `make docs` fails when controls next to each other on a picture have different heights.
- `lines.tsx`: lays out a grid of `Field`s, with checkboxes on lines of their own.
  A form on a page gets `@container` and `Lines` without `grid`: the columns then fill the
  card. Never stack inputs in one narrow column or limit the width of a form.
- Every page is one stack: `PageHead`, then `Panel`s of the full width below each other, with
  `space-y-4`. Never put panels with different contents next to each other, because their heights
  differ. Only tiles and cards of one kind share a row. What a panel is for goes in its `about`, and
  its buttons, also the one that saves, in its `actions`. Both stand in the line of the title. A
  `CollectionPage` below something else gets `part`. An empty list is one line.
- `form.tsx`: describe inputs as `Field`s for `Editor` or `Input`. An input of
  your own gets `className="field"`.
  Long forms get columns by themselves. Give a rarely needed field `more: true`, and
  the fields of a large entry a `tab`. A dialog
  should fit on a screen of 1440 by 780 pixels without scrolling.
- `help.tsx`: explanations never stand on the page. They stand behind a question mark that shows them on hover and keeps
  them open on a click. Give `help` to a `Field`, and `about` to a `PageHead`, `Panel`, `CollectionPage`, `Feature` mode or
  `Pick` option, and they make the question mark. Elsewhere, put `Help` behind the heading or label. Write for an engineer, with
  the usual technical terms: what the setting does, what happens when it is empty, its default and limits, what it needs, and
  an example value. `{ text, doc }` links to the part of the documentation about it, such as `doc: "vpn#tunnels"`. Without `doc` the link
  goes to the `doc` of the page in `main.tsx`, which every page has. `web/test/help.test.mjs` fails when a page or heading does
  not exist. Only what somebody has to know at that moment stays visible: states, errors, and what a button is about to break.
  The texts of a page stand together in `web/src/texts/PAGE.ts`, and the page uses them as `texts.NAME`. Name options in them
  exactly as their labels do, and change both together.
- `flows.ts`: the diagram below the title of a page, which shows what comes before and after its feature. `PageHead` draws it for the
  pages in `pages`, and the same diagram serves every page that is a part of it. A box or a part of one has a technical term, how many
  there are or whether it works, and `to`, its page. What is off or not there yet is pale (`off`). Arrows say in one or two words what
  happens between. No sentences: those go behind the question mark. Name what it `needs` of the live state in `sources` of `diagram.tsx`,
  with the query key of the page. It has to fit next to the menu on a screen of 1440 pixels. Leave it out where nothing flows, or where the
  page draws this itself. `web/test/flows.test.mjs` checks the pages and links.
- `feature.tsx`: what can be off has a `Feature` at the top of its page. Each choice says what
  it does, and below them stands what to do next. `PolicyModes` lists the policies it applies
  to.
- Buttons have the usual word for what they do, the same one on each page: Refresh, Check for updates, Scan, Create, Import, Export,
  Remove, Reset, Try again, Reconnect.
- Text: say nothing twice. `about` is one short line with what the title does not say, or is left out. The first list
  of a page has no heading that repeats the title of the page. What needs more words goes in `docs/`. Words that other
  firewalls use for a feature go in `words` of the page in `main.tsx`, where the search finds them.
- `ports.tsx`: `PortIcon` for a port of the machine, drawn as copper, SFP, Wi-Fi or mobile. Its `kind` comes with the
  status of interfaces and of the hardware, next to `card`, its maker and model. `useCards` in `api.ts` looks that up by name.
- `logs.tsx`: the switch between settings and their log, which `PageHead` shows. Add a page that writes to the log to
  `pages` there, with the search for its entries. Every service has a line in `parts` there, which puts it in the menu
  of the log and gives its page the switch.
- `near.tsx`: `NearMenu` for what one can do with a row, and `Hover` for a card with more about an object.
  `Switch` in `ui.tsx` is for what changes at once. In a form, use `Check`.
- `policy.tsx`: `PolicyDialog` has every part of a policy, `QuickEdit` changes one cell of the list. Both use the
  same fields and `tidy`, so a new part that the list should change only needs an entry in `quick`. With `website` it
  leaves out what does not fit a policy for a server pool, for the page Reverse proxy.
- `picker.tsx`: every menu to choose from a list. Use `Select` outside of `Field`s, and never a `<select>` of the
  browser, which looks different on each system. `Suggest` is for text with suggestions.
- `ports()` in `objects.ts`: options that are interfaces. Their menus show the zone and whether it is connected. Give
  an option that uses an interface, such as an SD-WAN line, its `port` and `zone`.
- `addressObjects` in `collections.tsx`: options for every setting that names an address object. They have the subnets and addresses of
  IPAM too (`ipam.ts`) and can add one. `fixedObjects` in `objects.ts` is for typed addresses that a name can stand for.
- `known.ts`: the ready-made address objects of `internal/model/addresses.txt`. Look up an object by name with
  `addressNamed`, which also finds those.
- `making.ts`: options that are names of other entries come from `names()`, `objects.ts` or
  `making()`, so the menu can also add a new one. A new kind goes into `nouns` there and
  into `makers` in `main.tsx`. Options can have a `group`. Menus get a search, except for a few fixed choices.
- `propose.ts`: the name that a new entry gets from its settings, until somebody types one. `CollectionPage` does this by
  itself once the list is in `makers` there. An `Editor` of your own says `of`, and so does a field of type `items`.
  Another form uses `useNaming`. Add each new list whose entries have a name to `makers` and `starts`, and leave out
  secrets, also those in web addresses. `web/test/named.test.mjs` fails for a list or a form without a suggestion. Where
  something else decides the name, such as an HTTP header, say so in the exceptions there.
- `net` on a field that takes an address or a network (`networks.ts` lists what it can say). The input then shows the
  part of the address that the network decides, takes only the rest, and offers free and planned addresses and known
  devices. `from` says which networks are possible, such as `ofInterface`. Give it to every new field for an address, with
  `free: true` if nobody may have it yet: the network is then asked, and the form warns about an address in use.
- "Used in" lists open the dialog of each place, through `dialogs` and `pageOf` in `main.tsx`.
  Add a new list with `CollectionPage` to `dialogs`. A page with editors of its own reads `at`
  from `Making`, as `vpn.tsx` does. Settings without a dialog open their page, if the menu
  says `of` which part of the configuration it is.
- `zones.tsx`: `ZoneName` and `ZonePair` show a zone with its icon and always the same colour.
- `index.css`: the only colours. Text: `text-ink`, `text-ink-2`, `text-soft`,
  `text-link`. Surfaces: `bg-panel`, `bg-raised`, `bg-hover`, `border-line`.
  Status: `text-good`, `text-warn`, `text-bad`, always together with a word.

- `Table`: a list of more than 15 rows gets a search by itself and scrolls below its heading. Say `filtered`
  when the page has a search of its own. Say `sorts` and each heading with a text sorts the rows that are shown.
  Give a `Cell` its `sort` when its text does not sort well, such as a time or a size.
- `filters.tsx`: `FilterBar` above a log or a list, and `ColumnFilter` in a `SortHead`, for lists that the
  firewall searches and sorts itself. Say which fields there are and how to `load` their values. The language
  is `internal/search`, and `search.ts` takes it apart for the filters. Use it for each new search.
- `charts.tsx`: `TimeChart`, `Spark` and `Ranking`, with `colors` that mean the same everywhere. What a graph
  needs over time goes into `internal/server/history.go`, which keeps it for a month.
- `charts.tsx` also has `Ring` for parts of a whole and `Meter` for a score.
- `cards.tsx`: the cards of the dashboards. An entry of `kinds` has a title, one sentence, a size and a
  component that fills whatever size it gets. It scrolls inside, says why it is empty, and its parts
  lead to the page about them. The same query keys as on the pages share their answers. Dashboards
  that everybody starts with are in `desk.ts`. Never rename a kind: people have saved it.
- `search.ts`: `logPage(word("policy", name))` links to the log with a filter.

The menu shows one section at a time, so keep a section at 14 pages or fewer. `groups` in `main.tsx` has the
sections, and the first page of each says `group`. Documentation writes a page as **Section › Page**.
Pages about one subject can share an item of the menu and show as tabs: give each the same `item`, add it to `items`, and say
`tab` if the tab needs a shorter name. Each keeps its own address, and documentation writes **Section › Item › Tab**, or only
**Section › Item** for the first one.

A new page in `main.tsx` gets `words`: what people may call it, also in other firewalls, and the settings on it. The search
(`find.tsx`) finds it by them, and the entries of the lists in `of` by their names. A page of 1440 by 780 pixels
should show what matters without scrolling.

Do not write colour values, fonts or `dark:` variants in a page. Icons come from
`lucide-react`. Names and addresses as the system writes them use `font-mono` or
`<Tag mono>`. Labels are in sentence case, buttons start with a verb, numbers
have a unit, and an unknown value is "—", not 0. If a part is missing, add it to
`ui.tsx`. The interface must work without internet, so load nothing from outside.

Look at the page in both themes and at 390 pixels wide.

## 6. Tests

- Unit tests for checks and generated files, next to the code.
- A test with real traffic in `test/e2e/run.py`: what must pass, and what must
  not. Functions named `t_...` run in the order of the file. Each must work
  after `t_basic` alone and undo what it changed. New packages go in
  `test/e2e/Dockerfile`.

- Security: what the firewall writes into files of other programs has to be checked with a
  pattern, or quoted. `internal/cli/hostile_test.go` tries hostile text in every setting that the
  documentation shows. A new operation of the API needs a sign-in unless `openPath` in
  `internal/server/access.go` names it. API keys with limits cannot use new operations that change
  something, unless `needs` there gives them the right `Configure` or `Propose`. Put what only a person may
  do in `personal`. A new section of the configuration that decides who gets in goes into `AccessParts` in
  `internal/model/central.go`, so that no key can be limited to it. The MCP server finds new operations by itself. A new service gets limits in its unit, and
  `test/security/units.sh` checks them. `test/security/attack.py` attacks a running test
  firewall, so add new kinds of attacks there. The workflow Security looks for known weaknesses.

- The watchdog: `test/watchdog/hang.sh` hangs a virtual machine, `interface.sh` takes real
  interfaces down and up, and `container.sh` restarts a pod in a real K3s. Run them when you
  change what restarts something.

`make test` must pass. `test/e2e/vm.sh --only basic,<name>` runs traffic tests in
a virtual machine when your own kernel lacks something. Do not skip a failing
test.

## 7. Documentation: `docs/`

Every feature has a page for its users: what it does, a short example, how to see
that it works, and what it cannot do. Change the page in the same pull request as the
feature. A new page goes into `nav` in `mkdocs.yml`, and a new feature into the table in
`README.md`.

- The lists of settings and commands are made from the code by `make docs`. So
  write descriptions in `api/openapi.yaml` and help texts for somebody who reads
  them there.
- Start examples with `fw>` or `fw#`. `make test` checks that these commands and
  settings exist. For the pages in `whole` in `internal/cli/reference_test.go` it
  also checks that a firewall accepts the examples together.
- Show each action in the web interface as well as on the command line, in tabs
  (`=== "Web interface"`, `=== "Command line"`), with a picture of the form filled in.
  You only name the picture, such as `![A policy](images/gui/policies/policies+guest-web.png)`
  for the dialog that adds the policy `guest-web`. `make docs` types the examples of the
  section into a real `kvguardd` and takes it, so pictures are never out of date and not in
  the repository. `cmd/kvguard-docs/screenshots.mjs` explains the names, and
  `example-status.mjs` has what a firewall in use would show.
- Write where a page is as in the menu, such as `**Network › DHCP**`. `make test` checks that it is there, so
  whoever moves or renames a page finds the texts to change.
- Use documentation addresses, such as 192.0.2.1, 198.51.100.1, 203.0.113.1,
  2001:db8:: and example.com.

`main` publishes the website, https://azrtydxb.github.io/Kuvryn-Guard/.

`CHANGELOG.md` is shown on the firewall after an update. Do not edit it in the pull request of a feature: the title
of the pull request goes into it when a release is made. So write a title that a user understands.

## Pull requests

GitHub runs the quick checks on each pull request, which take a few minutes. So run the traffic tests
of your feature yourself before you open it (`test/e2e/vm.sh --only basic,<name>`), and say in the
pull request which ones passed. When a change touches `iso/`, `packaging/` or the updates, GitHub also
builds the update and tries it on an installed firewall. A changed installer is installed as a whole.
`iso/changed.sh` decides.

All traffic tests and a whole installation run for each minor release (`2.1.0`), not for patches
(`2.1.1`). Start them for any branch by hand with the workflow Build. A traffic test that takes over 30
seconds goes in `LONG` in `test/e2e/run.py`. The spanning tree has tests of its own, `sudo make spanning-test`.

Work on your own branch and keep it to one feature. In lists where several
branches add a line, keep both lines when merging. Changes to the engine, the
policy model or the way files are applied affect everybody, so discuss them
first.
