package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestChangelog(t *testing.T) {
	s, net, local := newServer(t)
	s.version = "0.2.7"
	if got := local.do("GET", "/changelog", "", "", 200); len(got["releases"].([]any)) != 0 {
		t.Errorf("without a file: %v", got)
	}
	s.Changelog = filepath.Join(t.TempDir(), "CHANGELOG.md")
	text := ""
	for _, v := range []string{"0.2.9", "0.2.8", "0.2.7", "0.2.6"} {
		text += "## [" + v + "](https://example.com/" + v + "), 2027-01-01\n\n- A change ([#1](https://example.com/1))\n\n"
	}
	if err := os.WriteFile(s.Changelog, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	news := func() string {
		t.Helper()
		var all, fresh []string
		for _, r := range local.do("GET", "/changelog", "", "", 200)["releases"].([]any) {
			x := r.(map[string]any)
			all = append(all, x["version"].(string))
			if x["new"] == true {
				fresh = append(fresh, x["version"].(string))
			}
		}
		return strings.Join(all, " ") + ", new: " + strings.Join(fresh, " ")
	}
	expect := func(when, want string) {
		t.Helper()
		if got := news(); got != want {
			t.Errorf("%s: %s, want %s", when, got, want)
		}
	}
	net.do("GET", "/changelog", "", "", 401)
	net.do("PUT", "/changelog/seen", "", "", 401)
	expect("new installation", "0.2.7 0.2.6, new: ")
	local.do("PUT", "/changelog/seen", "", "", 204)
	s.version = "0.2.9"
	expect("two versions later", "0.2.9 0.2.8 0.2.7 0.2.6, new: 0.2.9 0.2.8")
	local.do("PUT", "/desk", "", `{"favourites":["/log"]}`, 204)
	expect("after saving dashboards", "0.2.9 0.2.8 0.2.7 0.2.6, new: 0.2.9 0.2.8")
	local.do("PUT", "/changelog/seen", "", "", 204)
	expect("seen", "0.2.9 0.2.8 0.2.7 0.2.6, new: ")
	if got := local.do("GET", "/desk", "", "", 200); len(got["favourites"].([]any)) != 1 {
		t.Errorf("the favourites are gone: %v", got)
	}
	s.version = "0.2.8"
	local.do("PUT", "/changelog/seen", "", "", 204)
	s.version = "0.2.9"
	expect("there and back", "0.2.9 0.2.8 0.2.7 0.2.6, new: ")
}

func TestModuleChangelog(t *testing.T) {
	s, _, local := newServer(t)
	s.Modules = t.TempDir()
	write := func(version, changes string) {
		t.Helper()
		text := `{"version":"` + version + `","time":"2027-01-0` + version + `T00:00:00Z","url":"https://example.com","changes":[` + changes + `]}`
		if err := os.WriteFile(filepath.Join(s.Modules, "dns-filter.changes"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, seen bool, want ...bool) {
		t.Helper()
		m := local.do("GET", "/changelog", "", "", 200)["modules"].([]any)[0].(map[string]any)
		if m["title"] != "DNS filter (Nexora)" || m["seen"] != seen {
			t.Errorf("%s: %v", when, m)
		}
		for i, c := range m["changes"].([]any) {
			if c.(map[string]any)["new"] != want[i] {
				t.Errorf("%s: %v, want %v", when, m, want)
			}
		}
	}
	one := `{"text":"One","url":"https://example.com/1","time":"2027-01-01T00:00:00Z"}`
	two := `{"text":"Two","url":"https://example.com/2","time":"2027-01-02T00:00:00Z"}`
	// A damaged list and a module that is not ours are left out.
	for name, text := range map[string]string{"ips.json": "{}", "ai-gateway.changes": "{"} {
		if err := os.WriteFile(filepath.Join(s.Modules, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("1", one)
	check("first time", false, false)
	local.do("PUT", "/changelog/seen", "", "", 204)
	write("2", two+","+one)
	check("updated", false, true, false)
	local.do("PUT", "/changelog/seen", "", "", 204)
	check("seen", true, false, false)
	write("1", one)
	local.do("PUT", "/changelog/seen", "", "", 204)
	write("2", two+","+one)
	check("there and back", true, false, false)
}

// Somebody who never saw a changelog gets what the last update brought.
func TestUpdatedFrom(t *testing.T) {
	for last, want := range map[string]string{
		`{}`: "",
		`{"last":{"version":"0.2.9","from":"0.2.7","undone":false}}`:                "0.2.7",
		`{"last":{"version":"0.2.9","from":"0.2.7","undone":true}}`:                 "",
		`{"last":{"version":"0.2.8","from":"0.2.7","undone":false}}`:                "",
		`{"last":{"version":"0.2.9","from":"0.2.9","undone":false,"baseOs":true}}`:  "",
		`{"last":{"version":"0.2.9","from":"0.2.7","undone":false,"module":"ips"}}`: "",
	} {
		var u api.UpdateStatus
		if err := json.Unmarshal([]byte(last), &u); err != nil {
			t.Fatal(err)
		}
		if got := updatedFrom(u, "0.2.9"); got != want {
			t.Errorf("%s: %q, want %q", last, got, want)
		}
	}
}

// Before an update stays, nothing is shown, so nothing counts as seen.
func TestSeenOnTrial(t *testing.T) {
	d := newDesks(t.TempDir())
	for _, x := range []struct {
		trial bool
		want  string
	}{{true, ""}, {false, "0.2.9"}} {
		if err := d.saw("ann", "0.2.9", nil, x.trial); err != nil {
			t.Fatal(err)
		}
		if all, err := d.read(); err != nil || all["ann"].Seen != x.want {
			t.Errorf("on trial %t: %q, %v", x.trial, all["ann"].Seen, err)
		}
	}
}
