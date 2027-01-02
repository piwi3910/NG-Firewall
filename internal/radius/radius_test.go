package radius

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestLook(t *testing.T) {
	dir := t.TempDir()
	state, events := filepath.Join(dir, "radius.json"), filepath.Join(dir, "events")
	c := model.Config{
		Radius:          &api.Radius{Enabled: model.Ptr(true)},
		Users:           []api.User{{Name: "ann"}},
		NetworkAccounts: &[]api.NetworkAccount{{Name: "anna", User: model.Ptr("ann")}, {Name: "old", Expires: model.Ptr("2020-01-01T00:00:00Z")}},
		Devices:         []api.Device{{Name: "laptop", Macs: &[]string{"02:00:00:00:00:09"}}},
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	addr := netip.MustParseAddr("192.0.2.7")
	open := func() *Manager {
		m := New(state, events)
		m.now = func() time.Time { return now }
		m.neighbours = func(context.Context) map[string][]netip.Addr {
			return map[string][]netip.Addr{"02:00:00:00:00:01": {addr}}
		}
		return m
	}
	m := open()
	write := func(s string) {
		if err := os.WriteFile(events, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	known := func() int { return len(m.look(t.Context(), c)) }

	write("accept\tap\t02-00-00-00-00-01\tanna\t\t20\t\naccept\tap\t020000000002\tAA\t020000000002\t\t\nnonsense\n")
	if got := m.look(t.Context(), c); len(got) != 1 || got[0].Addr != addr || got[0].User != "ann" {
		t.Fatal(got)
	}
	if b, _ := os.ReadFile(events); len(b) > 0 {
		t.Error("read lines stay in the file")
	}
	s := m.Status(c)
	if len(s.Connected) != 2 || model.Str(s.Connected[1].User) != "ann" || *s.Connected[1].Vlan != 20 || s.Connected[0].Account != nil || len(s.Recent) != 2 {
		t.Errorf("%+v", s)
	}
	m = open()
	if known() != 1 {
		t.Error("forgotten after a restart")
	}
	// An older access point says late that the device left it.
	write("accept\tother\t02-00-00-00-00-01\tanna\t\t20\t\nreport\tap\t02-00-00-00-00-01\tanna\t\t\tStop\n")
	if known() != 1 {
		t.Error("forgotten after moving to another access point")
	}
	write("report\tother\t02-00-00-00-00-01\tanna\t\t\tStop\n")
	if known() != 0 {
		t.Error("still known after leaving")
	}
	write("accept\tap\t02-00-00-00-00-01\tanna\t\t\t\n")
	known()
	c.Users[0].Disabled = model.Ptr(true)
	if known() != 0 {
		t.Error("a disabled user is still known")
	}
	c.Users[0].Disabled = nil
	now = now.Add(23 * time.Hour)
	write("report\tap\t02-00-00-00-00-01\tanna\t\t\tInterim-Update\n")
	known()
	now = now.Add(23 * time.Hour)
	if known() != 1 {
		t.Error("forgotten although the access point reports it")
	}
	now = now.Add(2 * time.Hour)
	if known() != 0 || len(m.Status(c).Connected) != 0 {
		t.Error("known without a sign for a day")
	}

	for line, want := range map[string]string{
		"reject\tap\t\tnobody\t\t\t": "There is no account with this name",
		"reject\tap\t\told\t\t\t":    "This account is off or has ended",
		"reject\tap\t\tanna\t\t\teap: Failed continuing EAP TTLS (21) session.  EAP sub-module failed": "Wrong password",
		"reject\tap\t\tanna\t\t\teap_peap: (TLS) Alert read:fatal:unknown CA":                          "The device does not trust the certificate of this firewall",
		"reject\tap\t\t02\t020000000009\t\t":                                                           "The device laptop may not join without a password",
		"reject\tap\t\t02\t020000000008\t\t":                                                           "This device is not known",
	} {
		write(line + "\n")
		known()
		if got := m.Status(c).Recent[0]; got.Accepted || model.Str(got.Reason) != want {
			t.Errorf("%q: %q", line, model.Str(got.Reason))
		}
	}

	write("reject\tap\t\tJ=C3=B6rg=0Aaccept=09x\t\t\t\n")
	known()
	if s := m.Status(c); model.Str(s.Recent[0].Account) != "Jörg\uFFFDaccept\uFFFDx" || s.Recent[1].Accepted {
		t.Errorf("%+v", s.Recent[:2])
	}

	if err := os.Remove(events); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, events); err != nil {
		t.Fatal(err)
	}
	known()
	if b, _ := os.ReadFile(other); string(b) != "keep" {
		t.Error("the server can empty files of others")
	}
	c.Radius.Enabled = nil
	known()
	if s := m.Status(c); s.Enabled || len(m.sessions) != 0 {
		t.Errorf("%+v", s)
	}
}
