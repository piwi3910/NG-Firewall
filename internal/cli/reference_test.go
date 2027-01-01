package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/conf"
	"github.com/piwi3910/NG-Firewall/internal/model"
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
	whole := []string{"address-plan.md", "home-network.md", "policies.md", "monitoring.md", "published-services.md", "certificates.md", "wifi.md", "watchdog.md"}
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
