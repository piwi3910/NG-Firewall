package assistant

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// gives lists the parts of the configuration that say who gets in, and sends
// those that say where data of the firewall or its users goes. A proposal may
// touch every part, but these stand out, because somebody who misleads the
// model would aim at them.
var (
	gives = append([]string{"devices", "guestAccess", "radius", "radiusClients", "networkAccounts"}, model.AccessParts...)
	sends = []string{"assistant", "alerts", "actions", "backups", "workloadBackup", "telemetry", "central", "decryption", "aiGateway", "controllers"}
)

// ErrOutdated is returned when a proposal would now do something else than what
// it showed.
var ErrOutdated = errors.New("the configuration changed since this was proposed, so applying it would do something else. Ask the assistant again")

var errLocksOut = errors.New("after this nobody could surely open the web interface or the command line of the firewall from any network. Keep https or ssh in the zone where the administrator is")

const maxCommands = 100

// apply runs set, delete and move commands on c.
func apply(c model.Config, commands []string) (model.Config, error) {
	if len(commands) == 0 || len(commands) > maxCommands {
		return c, fmt.Errorf("give 1 to %d commands", maxCommands)
	}
	t, err := conf.ToTree(c)
	if err != nil {
		return c, err
	}
	for _, line := range commands {
		if strings.ContainsFunc(line, hidden) {
			return c, fmt.Errorf("%q has invisible characters", line)
		}
		ws, err := conf.Split(line)
		if err != nil {
			return c, fmt.Errorf("%s: %w", line, err)
		}
		if len(ws) < 2 {
			return c, fmt.Errorf("%q is not a whole command", line)
		}
		run := map[string]func(conf.Tree, []string) error{"set": conf.Set, "delete": conf.Delete, "move": conf.Move}[ws[0]]
		if run == nil {
			return c, fmt.Errorf("%s: start with set, delete or move", line)
		}
		if err := run(t, ws[1:]); err != nil {
			return c, fmt.Errorf("%s: %w", line, err)
		}
	}
	next, err := conf.FromTree(t)
	if err != nil {
		return c, err
	}
	// Who asked for this is not known here, so nobody's device is spared.
	model.StartQuarantine(c, &next, "", "", time.Time{})
	model.Modernize(&next)
	return next, nil
}

// allowed refuses new secrets. The model is not meant to know any, and the
// administrator would only see ******** and could not judge it.
func allowed(changes []api.Change) error {
	for _, x := range changes {
		if n := nodeAt(x.Path); n != nil && n.Secret && x.Kind != api.ChangeKindRemoved {
			return fmt.Errorf("a proposal cannot set a secret, because the administrator could not see its value: %s. Propose the rest without it if that works, and ask the administrator to enter it on the page for this setting", conf.PathWords(x.Path))
		}
	}
	return nil
}

// nodeAt finds the description of the setting at an API path.
func nodeAt(path []string) *schema.Node {
	n := schema.Root
	for i := 0; i < len(path) && n != nil; i++ {
		if n = n.ByJSON(path[i]); n != nil && n.Kind == schema.Collection {
			i++ // the name of the entry
		}
	}
	return n
}

// plan works out what commands do to c.
func plan(c model.Config, commands []string) ([]api.Change, []string, []api.ProposalTouches, error) {
	next, err := apply(c, commands)
	if err != nil {
		return nil, nil, nil, err
	}
	changes := model.Diff(c, next)
	if len(changes) == 0 {
		return nil, nil, nil, errors.New("these commands change nothing")
	}
	if err := allowed(changes); err != nil {
		return nil, nil, nil, err
	}
	// The firewall makes missing keys of a new tunnel itself.
	model.MakeSecrets(&next)
	if p := model.Validate(next); len(p) > 0 {
		var out []string
		for _, x := range p {
			out = append(out, conf.PathWords(x.Path)+": "+x.Message)
		}
		return nil, nil, nil, errors.New("the result has problems: " + strings.Join(out, "; "))
	}
	if review.LocksOut(c, next) {
		return nil, nil, nil, errLocksOut
	}
	var touches []api.ProposalTouches
	if review.Entrance(c) != review.Entrance(next) || slices.ContainsFunc(changes, func(x api.Change) bool { return slices.Contains(gives, x.Path[0]) || x.Path[0] == "central" }) {
		touches = append(touches, api.ProposalTouchesAccess)
	}
	if slices.ContainsFunc(changes, func(x api.Change) bool { return slices.Contains(sends, x.Path[0]) || model.SendsIncidents(x.Path) }) {
		touches = append(touches, api.ProposalTouchesData)
	}
	return changes, append(ways(c, next), warnings(c, next, changes)...), touches, nil
}

// ways compares how people get to the web interface and the command line.
func ways(old, next model.Config) []string {
	var out []string
	was, is := review.Managed(old), review.Managed(next)
	zone := func(c model.Config, port string) string {
		for _, z := range c.Zones {
			if slices.Contains(z.Interfaces, port) {
				return z.Name
			}
		}
		return "none"
	}
	ports := map[string]bool{}
	for _, m := range []map[string][2]review.Way{was, is} {
		for p := range m {
			ports[p] = true
		}
	}
	for _, p := range slices.Sorted(maps.Keys(ports)) {
		for i, what := range []string{"the web interface", "the command line over SSH"} {
			a, b := was[p][i], is[p][i]
			switch {
			case b == review.Closed && a != b:
				out = append(out, fmt.Sprintf("Nobody can open %s on %s (zone %s) any more. If you are connected there, this cuts you off.", what, p, zone(old, p)))
			case b == review.Some && a == review.Open:
				out = append(out, fmt.Sprintf("Only some can still open %s on %s (zone %s). Check that you are one of them.", what, p, zone(old, p)))
			case b > a:
				out = append(out, fmt.Sprintf("More people can open %s, on %s (zone %s).", what, p, zone(next, p)))
			}
		}
	}
	return out
}

// warnings says in our own words what deserves a look, because the reason that
// comes with a proposal is only what the outside service says.
func warnings(old, next model.Config, changes []api.Change) []string {
	old = model.Link(old, &next) // so that an entry with a new name is compared with itself
	var out []string
	add := func(format string, args ...any) {
		if s := fmt.Sprintf(format, args...); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	policy := func(c model.Config, name string) *api.Policy {
		if i := slices.IndexFunc(c.Policies, func(p api.Policy) bool { return p.Name == name }); i >= 0 && !model.Bool(c.Policies[i].Disabled) {
			return &c.Policies[i]
		}
		return nil
	}
	for _, x := range changes {
		name := ""
		if len(x.Path) > 1 {
			name = x.Path[1]
		}
		switch x.Path[0] {
		case "policies":
			if x.Kind == api.ChangeKindMoved {
				add("The order of the policies changes, and the first match decides.")
				continue
			}
			was, is := policy(old, name), policy(next, name)
			if is != nil && is.Action == api.PolicyActionAllow {
				add("Policy %s allows traffic. Check who it lets in, and to where.", name)
			}
			if is != nil && (was == nil || !reflect.DeepEqual(was.WayOut, is.WayOut)) && is.WayOut != nil || was != nil && was.WayOut != nil && (is == nil || is.WayOut == nil) {
				add("The traffic of policy %s takes another way.", name)
			}
			if is != nil && is.SendTo != nil && (was == nil || !reflect.DeepEqual(was.SendTo, is.SendTo)) {
				add("Policy %s makes a server reachable from zone %s, perhaps from the internet.", name, is.From)
			}
			if is != nil && is.Sender != nil && (was == nil || !reflect.DeepEqual(was.Sender, is.Sender)) {
				add("The traffic of policy %s leaves with another sender address.", name)
			}
			if was != nil && !reflect.DeepEqual(was.WebFirewall, is0(is).WebFirewall) {
				add("The inspection of requests by policy %s changes. Check that it still stops attacks.", name)
			}
			if was != nil && was.Ips != nil && is != nil && (is.Ips == nil || *was.Ips == api.IpsModeBlock && *is.Ips != api.IpsModeBlock) {
				add("Policy %s no longer stops attacks, or no longer looks for them.", name)
			}
			if was != nil && was.Antivirus != nil && is != nil && (is.Antivirus == nil || *was.Antivirus == api.AntivirusModeBlock && *is.Antivirus != api.AntivirusModeBlock) {
				add("Policy %s no longer stops malware in downloads, or no longer looks for it.", name)
			}
			if is != nil && opens(*is) && (was == nil || !opens(*was)) {
				add("Policy %s opens encrypted connections. Check whose, and that they may be read.", name)
			}
			if was != nil && opens(*was) && is != nil && !opens(*is) {
				add("Policy %s no longer looks inside encrypted connections.", name)
			}
			if was != nil && was.Action != api.PolicyActionAllow && (is == nil || is.Action == api.PolicyActionAllow) {
				add("Policy %s no longer blocks traffic.", name)
			}
			if was != nil && is != nil && was.Action != api.PolicyActionAllow && is.Action != api.PolicyActionAllow {
				add("Policy %s blocks other traffic than before.", name)
			}
		case "ruleSets":
			add("Rule set %s changes in every place that applies it.", name)
		case "standards":
			add("Standard %s changes the sender address, the way out, the inspection or the logging of all traffic between its zones.", name)
		case "serverPools":
			add("Load balancer %s changes for every policy that sends traffic to it.", name)
		case "reverseProxies":
			add("Reverse proxy %s changes for every policy that sends visitors through it.", name)
		case "networkTranslations":
			add("Networks are translated in another way, so their devices can be reached at other addresses.")
		case "webFilters":
			add("Policies allow other websites, where they use %s.", name)
		case "fileTypes":
			add("File type %s changes wherever it is blocked or not scanned.", name)
		case "domainLists":
			add("Domain list %s changes wherever it is blocked, allowed or left out of inspection.", name)
		case "tenantRestrictions":
			add("People can sign in to cloud services with other accounts than before, where policies or the proxy use %s.", name)
		case "timeRanges":
			add("Policies hold at other times, where they use %s.", name)
		case "addresses":
			add("Address object %s changes everywhere it is used.", name)
		case "services":
			add("Service %s changes in every policy that uses it.", name)
		case "zones":
			add("Zone %s changes, and with it what its networks may reach.", name)
		case "interfaces":
			add("Interface %s changes. This can cut off your own access.", name)
		case "apps":
			add("App %s changes in every policy that uses it.", name)
		case "routes":
			add("Traffic to %s takes another way.", name)
		case "vrfs":
			add("Networks in VRF %s take other routes. This can cut off your own access.", name)
		case "routing":
			add("Routes learned from or told to other routers change, and with them the way traffic takes.")
		case "dhcpRelay":
			add("Another server hands out addresses on %s.", name)
		case "monitors", "schedules":
			add("%s changes, and with it what happens by itself and when.", conf.PathWords(x.Path[:min(2, len(x.Path))]))
		case "mdns":
			add("Devices in other networks can see each other's names.")
		case "ips":
			add("Intrusion prevention changes. Check that it still stops what you expect.")
		case "users":
			r, ok := rights(next, name)
			before, had := rights(old, name)
			switch {
			case !ok:
				add("User %s is removed and can no longer sign in.", name)
			case r&^before != 0:
				add("User %s may do more than before. Role: %s.", name, role(next, name))
			case !had:
				add("User %s is new.", name)
			default:
				add("User %s changes. Check that the right person can sign in, and nobody else.", name)
			}
			if x.Kind == api.ChangeKindRemoved && len(x.Path) > 2 && (x.Path[2] == "twoFactor" || x.Path[2] == "password") {
				add("User %s loses a password or the second factor.", name)
			}
		case "groups":
			add("Group %s changes, and with it what its members may do.", name)
		case "signIn", "bastion", "sshServers", "portal", "portalApps", "guestAccess", "radius", "radiusClients", "radiusServers", "networkAccounts", "devices":
			add("%s changes, which decides who gets in.", conf.PathWords(x.Path[:1]))
		case "assistant":
			add("The assistant itself changes: where your questions and parts of the configuration go, or what it may send.")
		case "alerts", "backups", "workloadBackup", "telemetry", "controllers", "aiGateway", "actions":
			add("%s changes, which can send data of this firewall to another place. Check the address.", conf.PathWords(x.Path[:1]))
		case "central", "cluster":
			add("Other firewalls can get a say over this one, or lose it.")
		case "decryption":
			add("Other encrypted connections are opened, or no longer. Check whose, and that they may be read.")
		case "containers":
			add("Container %s runs a program from outside on this firewall. Check where it comes from.", name)
		case "certificates", "acme", "dnsAccounts":
			add("Certificates change. Browsers and VPN devices can stop trusting this firewall.")
		case "updates":
			add("Updates are installed in another way or at another time.")
		case "threatBlocking", "blockAttackers", "quarantine", "decoy", "behaviour", "antivirus", "dnsFilter", "webFirewall":
			add("Protection changes: %s. Check that it still stops what you expect, and does not block yourself.", conf.PathWords(x.Path[:1]))
		case "incidents":
			add("Incidents are found in another way, or sent to the service of the assistant by themselves or no longer.")
		case "securityCheck":
			add("The security check no longer warns about something, or warns again.")
		case "dns":
			if len(x.Path) > 1 && x.Path[1] == "forwarders" {
				add("Other servers answer the DNS questions of your network.")
			}
		case "subnets", "allocations", "tags", "tagging", "dhcp", "ntp", "timeSources", "ptpServers", "igmpProxy", "nat64", "shaping":
			// What changes says enough.
		default:
			add("%s changes.", conf.PathWords(x.Path[:1]))
		}
		whole := 1 // the words that name what has the secret
		if n := schema.Root.ByJSON(x.Path[0]); n != nil && n.Kind == schema.Collection {
			whole = 2
		}
		if len(x.Path) > whole && holdsSecret(old, x.Path) {
			add("%s keeps its stored password or key. Check that it is not sent to somebody else.", conf.PathWords(x.Path[:whole]))
		}
	}
	return out
}

func rights(c model.Config, user string) (model.Rights, bool) {
	_, ok := model.User(c, user)
	return model.UserRights(c, user, model.GroupsOf(c, user)), ok
}

func role(c model.Config, user string) string {
	if u, _ := model.User(c, user); u.Role != nil {
		return string(*u.Role)
	}
	return "from its groups"
}

func is0(p *api.Policy) api.Policy {
	if p == nil {
		return api.Policy{}
	}
	return *p
}

// holdsSecret reports whether the entry that path is in has a secret.
func holdsSecret(c model.Config, path []string) bool {
	t, err := conf.ToTree(c)
	if err != nil {
		return true
	}
	coll := schema.Root.ByJSON(path[0])
	if coll == nil {
		return false
	}
	part := t[path[0]]
	if coll.Kind == schema.Collection {
		e, _ := conf.Entry(coll, t, path[1])
		if e == nil {
			return false
		}
		part = []any{e}
	}
	found := false
	_ = schema.Secrets(conf.Tree{path[0]: part}, func(_ []string, v string) (string, error) {
		found = true
		return v, nil
	})
	return found
}

func same(a, b []api.Change) bool {
	return slices.EqualFunc(a, b, func(x, y api.Change) bool {
		return x.Kind == y.Kind && slices.Equal(x.Path, y.Path) && model.Str(x.Before) == model.Str(y.Before) && model.Str(x.After) == model.Str(y.After)
	})
}

// opens says whether p reads what is in encrypted connections.
func opens(p api.Policy) bool {
	t := model.Tls(p)
	return t == api.PolicyTlsOpen || t == api.PolicyTlsOwnServers
}
