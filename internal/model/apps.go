package model

import (
	"regexp"
	"slices"
	"sync"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
)

// maxApps keeps the numbers of all apps below what fits in a packet mark.
const maxApps = 2000

// OwnApps returns the apps of the configuration for the classifier.
func OwnApps(c Config) []apps.App {
	out := []apps.App{}
	for _, a := range List(c.Apps) {
		title := Str(a.Description)
		if title == "" {
			title = a.Name
		}
		out = append(out, apps.App{Name: a.Name, Title: title, Domains: a.Domains})
	}
	return out
}

// IdentifiesApps reports whether the rules need to know the app of any
// connection.
func IdentifiesApps(c Config) bool {
	return IdentifiesAll(c) || slices.ContainsFunc(c.Policies, func(p api.Policy) bool {
		return !Bool(p.Disabled) && p.To != Firewall && AsksFirst(p)
	})
}

// AsksFirst reports whether p decides by the first data of a connection, which
// tells its app and its website.
func AsksFirst(p api.Policy) bool { return len(List(p.Apps)) > 0 || Str(p.WebFilter) != "" }

var domainRE = regexp.MustCompile(`^(\*\.)?([a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func (v *checker) apps() {
	own := List(v.c.Apps)
	keys(v, "apps", own, func(a api.App) string { return a.Name }, nameRE, nameRule)
	if len(own) > maxApps {
		v.add(at("apps"), "Use at most %d apps", maxApps)
	}
	for _, a := range own {
		// Other names of the firewall can be taken, because an update may bring
		// an app that somebody already made. See apps.New.
		if a.Name == "web" || a.Name == apps.Unknown {
			v.add(at("apps", a.Name), "The firewall uses this name itself")
		}
		if len(a.Domains) == 0 {
			v.add(at("apps", a.Name, "domains"), "Add at least one domain")
		}
		for _, d := range a.Domains {
			if len(d) > 253 || !domainRE.MatchString(d) {
				v.add(at("apps", a.Name, "domains"), "%q is not a domain", d)
			}
		}
	}
	for _, p := range v.c.Policies {
		list := List(p.Apps)
		if len(list) > 0 && p.To == Firewall {
			v.add(at("policies", p.Name, "apps"), "Traffic to the firewall itself has no app")
		}
		v.appNames(list, at("policies", p.Name, "apps"))
	}
}

// appNames checks a list of apps and categories of apps.
func (v *checker) appNames(list, where []string) {
	for i, a := range list {
		if !slices.ContainsFunc(List(v.c.Apps), func(o api.App) bool { return o.Name == a }) && !builtinApps()[a] {
			v.add(where, "There is no app or category named %q", a)
		}
		if slices.Contains(list[:i], a) {
			v.add(where, "%q is listed twice", a)
		}
	}
}

// builtinApps has the apps that come with the firewall and their categories.
var builtinApps = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	for _, a := range apps.Builtin() {
		out[a.Name], out[a.Category] = true, true
	}
	return out
})
