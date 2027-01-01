package assistant

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/conf"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/schema"
)

// changeable lists the parts of the configuration that a proposal may touch.
// Who manages the firewall, how they sign in and where secrets are sent is not
// in it, and neither is a part that somebody adds later without thinking of
// the assistant.
var changeable = []string{
	"interfaces", "zones", "addresses", "services", "tags", "tagging", "policies", "ruleSets", "standards", "serverPools", "networkTranslations", "timeRanges", "webFilters",
	"routes", "vrfs", "routing", "monitors", "schedules", "dhcp", "dhcpRelay", "dns", "ntp", "timeSources", "mdns", "igmpProxy", "nat64",
	"shaping", "ips", "apps", "subnets", "allocations",
}

// ErrOutdated is returned when a proposal would now do something else than what
// it showed.
var ErrOutdated = errors.New("the configuration changed since this was proposed, so applying it would do something else. Ask the assistant again")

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
	model.Modernize(&next)
	return next, nil
}

// allowed refuses changes to parts that are not for the assistant, and to
// secrets.
func allowed(changes []api.Change) error {
	for _, x := range changes {
		if !slices.Contains(changeable, x.Path[0]) {
			return fmt.Errorf("the assistant may not change %s. An administrator has to do that by hand", conf.PathWords(x.Path))
		}
		if n := nodeAt(x.Path); n != nil && n.Secret {
			return fmt.Errorf("the assistant may not set or remove a secret: %s", conf.PathWords(x.Path))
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
func plan(c model.Config, commands []string) ([]api.Change, []string, error) {
	next, err := apply(c, commands)
	if err != nil {
		return nil, nil, err
	}
	changes := model.Diff(c, next)
	if len(changes) == 0 {
		return nil, nil, errors.New("these commands change nothing")
	}
	if err := allowed(changes); err != nil {
		return nil, nil, err
	}
	// The firewall makes missing keys of a new tunnel itself.
	model.MakeSecrets(&next)
	if p := model.Validate(next); len(p) > 0 {
		var out []string
		for _, x := range p {
			out = append(out, conf.PathWords(x.Path)+": "+x.Message)
		}
		return nil, nil, errors.New("the result has problems: " + strings.Join(out, "; "))
	}
	return changes, warnings(c, next, changes), nil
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
			add("Server pool %s changes for every policy that sends traffic to it.", name)
		case "networkTranslations":
			add("Networks are translated in another way, so their devices can be reached at other addresses.")
		case "webFilters":
			add("Policies allow other websites, where they use %s.", name)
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
		case "dns":
			if len(x.Path) > 1 && x.Path[1] == "forwarders" {
				add("Other servers answer the DNS questions of your network.")
			}
		}
		if len(x.Path) > 2 && holdsSecret(old, x.Path) {
			add("%s keeps its stored password or key. Check that it is not sent to somebody else.", conf.PathWords(x.Path[:2]))
		}
	}
	return out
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
