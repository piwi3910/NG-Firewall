// Package apps recognizes which app a connection belongs to.
//
// It looks at the first data of a connection: the server name of TLS, QUIC and
// HTTP, or the way other protocols start. It keeps no global state, so any
// process can use it.
package apps

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// App is something that a policy can name.
type App struct {
	Name     string
	Title    string
	Category string
	// PartOf are other categories and apps that stand for this one too. The
	// category of such an app stands for it as well.
	PartOf []string
	// Lists are files of domain-list-community, only used to make domains.txt.
	Lists   []string
	Domains []string
	typed   int // how many of the domains come from apps.txt
}

// Unknown is the app of a connection that nothing recognized.
const Unknown = "unknown"

// Categories with their titles. Policies can name them like an app.
var Categories = []struct{ Name, Title string }{
	{"general", "Websites and large providers"},
	{"work", "Work"},
	{"development", "Software development"},
	{"ai", "AI assistants"},
	{"calls", "Calls and meetings"},
	{"messaging", "Messaging"},
	{"mail", "Mail"},
	{"social", "Social media"},
	{"dating", "Dating"},
	{"video", "Video"},
	{"music", "Music and audio"},
	{"games", "Games"},
	{"news", "News and sports"},
	{"education", "Education and reference"},
	{"shopping", "Shopping"},
	{"food", "Food and restaurants"},
	{"travel", "Travel, transport and maps"},
	{"health", "Health and fitness"},
	{"finance", "Payments and finance"},
	{"smart-home", "Smart home, devices and cars"},
	{"file-transfer", "Files and storage"},
	{"file-sharing", "File sharing"},
	{"databases", "Databases and queues"},
	{"remote-access", "Remote access"},
	{"vpn", "VPN and proxies"},
	{"security", "Security and sign-in"},
	{"updates", "Software and updates"},
	{"network", "Network services"},
	{"industrial", "Industry and buildings"},
	{"ads", "Ads and tracking"},
	{"adult", "Adult and gambling"},
}

//go:embed apps.txt
var table string

//go:embed domains.txt
var domains string

// Table reads apps.txt.
func Table() []App {
	var out []App
	list := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	}
	for line := range strings.Lines(table) {
		line = strings.TrimSpace(line)
		f := strings.Split(line, "|")
		if line == "" || line[0] == '#' {
			continue
		}
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		in := list(f[2])
		a := App{Name: f[0], Title: f[1], Category: in[0], PartOf: in[1:], Lists: list(f[3])}
		if len(f) > 4 {
			a.Domains = list(f[4])
			a.typed = len(a.Domains)
		}
		out = append(out, a)
	}
	return out
}

// Builtin lists the apps that come with the firewall.
var Builtin = sync.OnceValue(func() []App {
	apps := Table()
	at := map[string]int{}
	for i, a := range apps {
		at[a.Name] = i
	}
	for line := range strings.Lines(domains) {
		if f := strings.Fields(line); len(f) > 1 && f[0] != "#" {
			if i, ok := at[f[0]]; ok {
				apps[i].Domains = append(apps[i].Domains, f[1:]...)
			}
		}
	}
	return append(apps, App{Name: Unknown, Title: "Not recognized", Category: "network"})
})

// Catalog finds apps by the name of a server.
type Catalog struct {
	Apps []App
	// byDomain has the number of the app. "=" in front is for the domain
	// without its subdomains.
	byDomain map[string]int
	// own has the names of own apps.
	own map[string]bool
}

// New returns a catalogue with the built-in apps and own ones, which win. An
// own app takes the place of a built-in one with the same name, because an
// update can bring an app that somebody had already made.
func New(own []App) *Catalog {
	c := &Catalog{own: map[string]bool{}, byDomain: map[string]int{}}
	for _, a := range own {
		c.own[a.Name] = true
	}
	for _, a := range Builtin() {
		if !c.own[a.Name] {
			c.Apps = append(c.Apps, a)
		}
	}
	n := len(c.Apps)
	c.Apps = append(c.Apps, own...)
	add := func(i int, domains []string) {
		for _, d := range slices.Backward(domains) {
			c.byDomain[strings.ToLower(strings.TrimPrefix(d, "*."))] = i
		}
	}
	// Later ones win: lists, then what apps.txt says, where the first line
	// counts, then own apps.
	for i, a := range c.Apps[:n] {
		add(i, a.Domains[a.typed:])
	}
	for i, a := range slices.Backward(c.Apps[:n]) {
		add(i, a.Domains[:a.typed])
	}
	for i, a := range slices.Backward(own) {
		add(n+i, a.Domains)
	}
	return c
}

// Find returns the number of an app by its name.
func (c *Catalog) Find(name string) (int, bool) {
	i := slices.IndexFunc(c.Apps, func(a App) bool { return a.Name == name })
	return i, i >= 0
}

// ByHost returns the app that a server belongs to. The most special domain
// counts.
func (c *Catalog) ByHost(host string) (App, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if i, ok := c.byDomain["="+host]; ok {
		return c.Apps[i], true
	}
	for host != "" {
		if i, ok := c.byDomain[host]; ok {
			return c.Apps[i], true
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return App{}, false
}

// Match returns the numbers of all apps that names stand for, which can be
// apps or categories. The name of an own app only stands for that one.
func (c *Catalog) Match(names []string) ([]int, error) {
	category := map[string]string{} // by app
	for _, a := range c.Apps {
		category[a.Name] = a.Category
	}
	var out []int
	for _, n := range names {
		found := false
		for i, a := range c.Apps {
			in := a.Name == n
			if !c.own[n] {
				in = in || a.Category == n || slices.ContainsFunc(a.PartOf, func(p string) bool { return p == n || category[p] == n })
			}
			if in {
				found = true
				if !slices.Contains(out, i) {
					out = append(out, i)
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("there is no app or category %q", n)
		}
	}
	slices.Sort(out)
	return out, nil
}
