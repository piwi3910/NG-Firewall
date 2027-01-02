package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

var example = regexp.MustCompile(`^\s*(?:fw|first|second)([>#])\s+(.*)$`)

// Every example in the documentation is a command that exists, and sets
// something that exists. Those of the guides, one after the other, also make a
// configuration that a firewall accepts.
func TestExamplesInTheDocumentation(t *testing.T) {
	pages, _ := filepath.Glob("../../docs/*.md")
	reference, _ := filepath.Glob("../../docs/reference/api.md")
	pages = append(pages, append(reference, "../../README.md")...)
	if len(pages) < 20 {
		t.Fatalf("found only %d pages", len(pages))
	}
	// Guides offer these instead of what comes before, so they start afresh.
	instead := []string{"## Internet with a fixed address", "## Change the inside network", "## Put it in one network with a cable", "## Join a Wi-Fi network", "## Both on one card"}
	whole := []string{"address-plan.md", "home-network.md", "policies.md", "monitoring.md", "published-services.md", "load-balancer.md", "certificates.md", "wifi.md", "watchdog.md"}
	for _, page := range pages {
		name := filepath.Base(page)
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile(page)
			if err != nil {
				t.Fatal(err)
			}
			x := tree(t)
			if name == "monitoring.md" || name == "watchdog.md" {
				do(t, x, "set interface dsl type pppoe parent eth0 mode none username u password p")
			}
			if name == "watchdog.md" {
				do(t, x, "set interface br0 type bridge mode static address 192.168.70.1/24")
				do(t, x, "set container home-assistant image example.com/app:1 interface br0 address 192.168.70.10")
			}
			usual := x
			for n, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "## ") {
					valid(t, name, whole, x)
					if x = usual; slices.Contains(instead, line) {
						x = tree(t)
					}
				}
				m := example.FindStringSubmatch(line)
				if m == nil {
					continue
				}
				text, _, _ := strings.Cut(m[2], "   #") // a remark behind the example
				ws, err := conf.Split(text)
				if err != nil {
					t.Errorf("line %d: %v", n+1, err)
					continue
				}
				if err := Known(ws, m[1] == "#"); err != nil {
					t.Errorf("line %d: %s: %v", n+1, text, err)
				}
				if m[1] != "#" {
					continue
				}
				edits := map[string]func(conf.Tree, []string) error{"set": conf.Set}
				if slices.Contains(whole, name) {
					edits["delete"], edits["move"] = conf.Delete, conf.Move
				}
				if edit := edits[ws[0]]; edit != nil {
					if err := edit(x, ws[1:]); err != nil {
						t.Errorf("line %d: %s: %v", n+1, text, err)
					}
				}
			}
			valid(t, name, whole, x)
		})
	}
}

var (
	menuEntry = regexp.MustCompile(`(?m)^  \{ to: "/[^"]*", label: "([^"]+)"(.*)$`)
	menuGroup = regexp.MustCompile(`\bgroup: "([^"]+)"`)
	menuItem  = regexp.MustCompile(`\bitem: "([^"]+)"`)
	menuTab   = regexp.MustCompile(`\btab: "([^"]+)"`)
	menuPath  = regexp.MustCompile(`\*\*([^*›]+) › ([^*›]+)(?: › ([^*]+))?\*\*`)
)

// The documentation says where a page is, such as **Network › DHCP**. That is
// where the menu of the web interface has it. Pages that share an item of the
// menu are its tabs, such as **Network › DNS › DNS zones**. And it mentions each page.
func TestMenuPathsInTheDocumentation(t *testing.T) {
	b, err := os.ReadFile("../../web/src/main.tsx")
	if err != nil {
		t.Fatal(err)
	}
	places := map[string]bool{}
	known := map[string]bool{"Dashboards": true} // sections and pages
	tabbed := map[string]bool{}                  // items with tabs
	group := ""
	var menu [][]string // for each page, the ways to write where it is
	for _, m := range menuEntry.FindAllStringSubmatch(string(b), -1) {
		if g := menuGroup.FindStringSubmatch(m[2]); g != nil {
			group = g[1]
			known[group] = true
		}
		known[m[1]] = true
		if i := menuItem.FindStringSubmatch(m[2]); i != nil {
			item, tab := group+" › "+i[1], m[1]
			if x := menuTab.FindStringSubmatch(m[2]); x != nil {
				tab = x[1]
			}
			menu = append(menu, []string{item + " › " + tab})
			if !tabbed[item] { // the first tab
				menu[len(menu)-1] = append(menu[len(menu)-1], item)
			}
			places[item], places[item+" › "+tab], tabbed[item] = true, true, true
			continue
		}
		menu = append(menu, []string{group + " › " + m[1]})
		places[group+" › "+m[1]] = true
	}
	if len(places) < 50 {
		t.Fatalf("found only %d pages in the menu", len(places))
	}
	pages, _ := filepath.Glob("../../docs/*.md")
	found := map[string]bool{}
	for _, page := range append(pages, "../../README.md") {
		b, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for n, line := range strings.Split(string(b), "\n") {
			for _, m := range menuPath.FindAllStringSubmatch(line, -1) {
				place := m[1] + " › " + m[2]
				if tabbed[place] && m[3] != "" {
					place += " › " + m[3]
				}
				if places[place] {
					found[place] = true
				} else if known[m[1]] { // others are menus of other products
					t.Errorf("%s, line %d: the menu has no %s", filepath.Base(page), n+1, place)
				}
			}
		}
	}
	var all, missing []string
	for _, ways := range menu {
		all = append(all, ways[0])
		if !slices.ContainsFunc(ways, func(w string) bool { return found[w] }) {
			missing = append(missing, ways[0])
		}
	}
	compare(t, "pages-in-the-documentation", all, missing, func(x string) string {
		return "no guide in docs/ says what this page is for. Write where it is as **" + x + "**"
	})
}

func valid(t *testing.T, page string, whole []string, x conf.Tree) {
	t.Helper()
	if !slices.Contains(whole, page) || t.Failed() {
		return
	}
	c, err := conf.FromTree(x)
	if err != nil {
		t.Fatal(err)
	}
	model.MakeSecrets(&c)
	for _, p := range model.Validate(model.Clone(c)) {
		t.Errorf("a firewall refuses the examples together: %+v", p)
	}
}
