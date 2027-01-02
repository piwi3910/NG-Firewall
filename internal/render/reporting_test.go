package render_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestReporting(t *testing.T) {
	const published = `
published-service shop from outside mode http port 80 host-name shop.example.com
published-service shop server a address 192.168.1.8
published-service shop server a port 80
published-service mail from outside mode tcp
published-service mail port 25
published-service mail server a address 192.168.1.9
published-service mail server a port 25
published-service mail log true
`
	const block = "policy no-games from inside to outside action reject app games\n"
	off := result(t, block+published)
	lacks(t, off.Ruleset(nil), "stopped4", "I inside-to-internet")
	lacks(t, off.Files[render.ProxyFile].Content, "ring ", "level operator")

	on := result(t, block+published+"reporting enabled\n")
	rules := on.Ruleset(nil)
	loads(t, rules)
	has(t, rules, "set stopped6 {", `log prefix "I inside-to-internet allow"`, "@stopped4 reject with tcp reset")
	// An ended connection has to be refused before it counts as known.
	forward := rules[strings.Index(rules, "chain forward {"):]
	if stop, known := strings.Index(forward, "@stopped4"), strings.Index(forward, "ct state established"); stop < 0 || known >= 0 && stop > known {
		t.Errorf("ended connections go on:\n%.1500s", forward)
	}
	proxy := on.Files[render.ProxyFile].Content
	has(t, proxy, "log ring@requests format raw daemon debug", "ring requests\n", "log stderr format raw daemon info", "set-log-level debug")
	lacks(t, proxy, "set-log-level silent")
	if _, err := exec.LookPath("haproxy"); err != nil {
		t.Log("the proxy settings were not checked, which needs haproxy")
		return
	}
	f := filepath.Join(t.TempDir(), "haproxy.cfg")
	if err := os.WriteFile(f, []byte(proxy), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("haproxy", "-c", "-f", f).CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "ring") || strings.Contains(l, "log-level") || strings.Contains(l, "unknown keyword") {
			t.Error(l)
		}
	}
}
