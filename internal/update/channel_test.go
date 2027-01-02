package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func offers(versions ...string) []offer {
	var out []offer
	for i, v := range versions {
		n, s := strings.CutSuffix(v, "!") // has security fixes
		out = append(out, offer{Version: n, Security: s, Architecture: runtime.GOARCH, Built: time.Unix(int64(i)*1000, 0)})
	}
	return out
}

func TestChoose(t *testing.T) {
	all := offers("2.1.0", "2.1.1!", "2.1.2", "2.1.3+build90", "2.2.0", "3.0.0", "3.0.1!", "3.1.0", "3.1.0+build120")
	for _, x := range []struct {
		name       string
		list       []offer
		channel    api.UpdatesChannel
		running    string
		best, held string
	}{
		{"releases", all, "releases", "2.1.0", "3.1.0", ""},
		{"nightly", all, "nightly", "2.1.0", "3.1.0+build120", ""},
		{"major leaves out the fix after it", all, "major", "2.1.0", "3.0.0", "3.0.1"},
		{"major has nothing before the next one", all[:5], "major", "2.1.2", "", ""},
		{"security stays on its line", all[:5], "security", "2.1.0", "2.1.1", ""},
		{"security tells about later lines", all, "security", "2.1.1", "", "3.0.1"},
		{"a release replaces a build before it", all, "releases", "3.1.0~build100", "3.1.0", ""},
		{"nothing newer", all, "releases", "3.1.0", "", ""},
		{"a build after the last release stays", all, "releases", "3.1.0+build100", "", ""},
		{"a fix made for both lines", offers("2.1.0", "2.2.0", "2.2.1!", "2.1.1!"), "security", "2.1.0", "2.1.1", ""},
		{"another machine", []offer{{Version: "9.0.0", Architecture: "riscv64"}, {Version: "9.0.0; rm", Architecture: runtime.GOARCH}}, "nightly", "1.0.0", "", ""},
	} {
		best, held := choose(x.list, x.channel, x.running)
		got := func(o *offer) string {
			if o == nil {
				return ""
			}
			return o.Version
		}
		if got(best) != x.best || got(held) != x.held {
			t.Errorf("%s: got %q and %q instead of %q and %q", x.name, got(best), got(held), x.best, x.held)
		}
	}
}

func TestLook(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p.deb"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	add := func(name, version, notes string) {
		var b bytes.Buffer
		if err := Pack(&b, Manifest{Version: version, Architecture: runtime.GOARCH, Built: time.Now(), Notes: notes, Install: []string{"ngfw"}}, dir, private); err != nil {
			t.Fatal(err)
		}
		files["/"+name] = b.Bytes()
	}
	add("one", "1.0.1", "Security: a stranger could sign in")
	add("two", "1.1.0", "More colours")
	list := func(l ...offer) {
		for i := range l {
			l[i].Architecture = runtime.GOARCH
		}
		files["/versions.json"], _ = json.Marshal(map[string]any{"versions": l})
	}
	list(offer{Version: "1.0.1", Security: true, URL: "one"}, offer{Version: "1.1.0", URL: "two"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := files[r.URL.Path]; ok {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	m := &Manager{client: srv.Client(), keys: func() ([]ed25519.PublicKey, error) { return []ed25519.PublicKey{public}, nil }}
	look := func(name string, c api.UpdatesChannel) (*found, *found, error) {
		o, err := m.look(context.Background(), srv.URL+"/"+name, c, "1.0.0")
		return o.best, o.held, err
	}

	best, held, err := look("versions.json", "releases")
	if err != nil || best.Version != "1.1.0" || best.url != srv.URL+"/two" || !best.secures || held != nil {
		t.Errorf("releases: %+v, %+v, %v", best, held, err)
	}
	if best, held, err = look("versions.json", "security"); err != nil || best.Version != "1.0.1" || held != nil {
		t.Errorf("security: %+v, %+v, %v", best, held, err)
	}
	if best, held, err = look("versions.json", "major"); err != nil || best != nil || held == nil || held.Version != "1.0.1" {
		t.Errorf("major: %+v, %+v, %v", best, held, err)
	}
	// A module has updates of its own, for one version of the firewall.
	var b bytes.Buffer
	x := Manifest{Version: "1.0.0+m20270105", Architecture: runtime.GOARCH, Install: []string{"kvguard-ips"}, Module: "ips", For: "1.0.0", Program: "8.0.10"}
	if err := Pack(&b, x, dir, private); err != nil {
		t.Fatal(err)
	}
	files["/ips"] = b.Bytes()
	o := offer{Version: x.Version, Architecture: runtime.GOARCH, URL: "ips", Module: "ips", For: "1.0.0"}
	files["/modules.json"], _ = json.Marshal(map[string]any{"versions": []offer{}, "modules": []offer{o}})
	for installed, want := range map[string]int{"1.0.0": 1, "1.0.0+m20270105": 0, "1.0.0+m20270106": 0} {
		m.modules = map[string]string{"ips": installed}
		got, err := m.look(context.Background(), srv.URL+"/modules.json", "releases", "1.0.0")
		if err != nil || got.best != nil || len(got.modules) != want {
			t.Errorf("module over %s: %+v, %v", installed, got, err)
		}
	}
	if got, err := m.look(context.Background(), srv.URL+"/modules.json", "releases", "1.0.1"); err != nil || len(got.modules) != 0 {
		t.Errorf("a module for another version: %+v, %v", got, err)
	}
	if best, _, err := look("ips", "releases"); err == nil {
		t.Errorf("a module counts as a version of the firewall: %+v", best)
	}
	// One file without a list, as before there were channels.
	if best, _, err = look("two", "releases"); err != nil || best.Version != "1.1.0" {
		t.Errorf("file: %+v, %v", best, err)
	}
	if best, held, err = look("two", "security"); err != nil || best != nil || held != nil {
		t.Errorf("file outside of the channel: %+v, %+v, %v", best, held, err)
	}
	// Nothing that only the list says counts.
	list(offer{Version: "1.0.2", Security: true, URL: "one"})
	if _, _, err = look("versions.json", "releases"); err == nil {
		t.Error("the list can rename an update")
	}
	list(offer{Version: "1.1.0", Security: true, URL: "two"})
	if _, _, err = look("versions.json", "releases"); err == nil {
		t.Error("the list can call anything a security fix")
	}
	files["/versions.json"] = []byte("{broken")
	if _, _, err = look("versions.json", "releases"); err == nil {
		t.Error("a broken list is accepted")
	}
}

func TestClock(t *testing.T) {
	zone, _ := time.LoadLocation("Europe/Brussels")
	at := func(s string) time.Time {
		x, err := time.ParseInLocation("2006-01-02 15:04", s, zone)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	daily := newClock[string](model.Ptr("03:30"), nil, zone)
	sunday := newClock(model.Ptr("23:00"), &[]api.UpdatesInstallDays{api.UpdatesInstallDaysSunday}, zone)
	for _, x := range []struct {
		c               clock
		now, open, next string
	}{
		{daily, "2026-12-31 03:29", "", "2026-12-31 03:30"},
		{daily, "2026-12-31 03:30", "2026-12-31 03:30", "2027-01-01 03:30"},
		{daily, "2026-12-31 06:29", "2026-12-31 03:30", "2027-01-01 03:30"},
		{daily, "2026-12-31 06:30", "", "2027-01-01 03:30"},
		{sunday, "2027-01-04 01:00", "2027-01-03 23:00", "2027-01-10 23:00"}, // past midnight
		{sunday, "2027-01-03 22:59", "", "2027-01-03 23:00"},
	} {
		_, next := x.c.around(at(x.now).UTC())
		var open string
		if o := x.c.open(at(x.now)); !o.IsZero() {
			open = o.Format("2006-01-02 15:04")
		}
		if open != x.open || !next.Equal(at(x.next)) {
			t.Errorf("%s at %s: open %q, next %s", x.c.at, x.now, open, next)
		}
	}
	ranges := model.Config{System: api.System{Timezone: model.Ptr("Europe/Brussels")}, TimeRanges: &[]api.TimeRange{
		{Name: "night", Periods: []api.TimePeriod{{Name: "x", Days: &[]api.TimePeriodDays{"friday"}, Weeks: &[]api.TimePeriodWeeks{"third"}, Start: model.Ptr("22:00"), End: model.Ptr("06:00")}}},
		{Name: "holidays", Periods: []api.TimePeriod{{Name: "x", Dates: &[]string{"2027-02-01", "2027-02-02", "2027-02-03"}}}},
	}}
	for _, x := range []struct{ name, now, open, next string }{
		{"night", "2027-01-15 21:59", "", "2027-01-15 22:00"},
		{"night", "2027-01-16 05:59", "2027-01-15 22:00", "2027-02-19 22:00"}, // until it ends, not three hours
		{"night", "2027-01-16 06:00", "", "2027-02-19 22:00"},
		{"holidays", "2027-02-03 10:00", "2027-02-03 00:00", ""}, // each day is a new chance
	} {
		c := clock{zone: zone, during: []string{x.name}, c: ranges}
		_, next := c.around(at(x.now))
		for what, l := range map[string]struct {
			got  time.Time
			want string
		}{"open": {c.open(at(x.now)), x.open}, "next": {next, x.next}} {
			if s := l.got.Format("2006-01-02 15:04"); l.want == "" && !l.got.IsZero() || l.want != "" && s != l.want {
				t.Errorf("%s at %s: %s is %s, want %s", x.name, x.now, what, s, l.want)
			}
		}
	}
	if _, next := (clock{zone: zone}).around(time.Now()); !next.IsZero() {
		t.Error("no time is a time")
	}
}

func TestNextStep(t *testing.T) {
	yes, no := func(string) bool { return true }, func(string) bool { return false }
	for name, x := range map[string]struct {
		s    situation
		want step
	}{
		"look first":              {situation{failedAgo: lookAgain, mayRestart: yes}, stepLook},
		"wait after a failure":    {situation{failedAgo: time.Minute, mayRestart: yes}, stepNone},
		"install":                 {situation{looked: true, online: "2.0.1", mayRestart: yes}, stepInstall},
		"install over an old one": {situation{looked: true, online: "2.0.1", ready: "2.0.0", restart: true, mayRestart: yes}, stepInstall},
		"not twice":               {situation{looked: true, online: "2.0.1", installed: true, restart: true, mayRestart: yes}, stepNone},
		"only install":            {situation{looked: true, ready: "2.0.0", mayRestart: yes}, stepNone},
		"install after the other": {situation{looked: true, online: "2.0.1", mayRestart: no}, stepWait},
		"rest of Debian":          {situation{looked: true, rest: true, restart: true, mayRestart: yes}, stepRest},
		"rest without a restart":  {situation{looked: true, rest: true, mayRestart: yes}, stepRest},
		"module":                  {situation{looked: true, module: "ips", rest: true, mayRestart: yes}, stepModule},
		"firewall before module":  {situation{looked: true, online: "2.0.1", module: "ips", mayRestart: yes}, stepInstall},
		"restart":                 {situation{looked: true, ready: "2.0.0", restart: true, mayRestart: yes}, stepRestart},
		"restart once":            {situation{looked: true, ready: "2.0.0", restart: true, restarted: true, mayRestart: yes}, stepNone},
		"wait for the other":      {situation{looked: true, ready: "2.0.0", restart: true, mayRestart: no}, stepWait},
		"nothing new":             {situation{looked: true, restart: true, mayRestart: yes}, stepNone},
	} {
		if got := x.s.next(); got != x.want {
			t.Errorf("%s: %d instead of %d", name, got, x.want)
		}
	}
	s := State{Systems: []System{{Name: "a", Version: "2.0.0", Started: true}, {Name: "b", Version: "2.0.1"}}}
	if x := s.ready("a"); x == nil || x.Name != "b" {
		t.Error("the installed version is not ready")
	}
	s.Systems[1].Version = "2.0.0"
	if x := s.ready("a"); x == nil || x.Name != "b" {
		t.Error("the same version with newer parts of Debian is not ready")
	}
	s.Systems[1].Failed = true
	if s.ready("a") != nil {
		t.Error("a version that did not work starts again")
	}
}
