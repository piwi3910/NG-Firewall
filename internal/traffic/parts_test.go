package traffic

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// A new service must not be missing in the log.
func TestEveryUnitHasAPart(t *testing.T) {
	units, err := os.ReadDir("../../packaging/units")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		if !strings.HasSuffix(u.Name(), ".service") {
			continue
		}
		if p, ok := PartOfUnit(u.Name()); !ok || !p.Valid() {
			t.Errorf("%s is in no part of the log. Add it to ofUnit in parts.go", u.Name())
		}
	}
}

// Every event that a channel can be told about belongs to a part.
func TestEventsHaveAPart(t *testing.T) {
	for event, want := range map[string]api.LogPart{
		"link-down": "interfaces", "sdwan-line-up": "sdwan", "power-battery-down": "ups", "sign-in": "blocks", "sender-over": "blocks",
		"ssh-host-key": "bastion", "ssh-request": "bastion", "shared-configuration-refused": "central", "update-done": "updates", "fault-over": "configuration", "guest": "guests",
		"something-new": "firewall",
	} {
		if got := partOf(api.Event{Kind: api.EventKindSystem, Event: &event}); got != want {
			t.Errorf("%s is in %q, not in %q", event, got, want)
		}
	}
	for _, x := range [][4]string{
		{"service-down", "kvguard-pppoe@dsl.service", "", "internet"}, {"module-fault", "dns-filter", "", "dns-filter"}, {"module-fault", "platform", "", "modules"},
		{"attack", "192.0.2.1", "192.0.2.1 connected to the decoy", "decoy"}, {"attack", "x", "sends an attack", "ips"},
	} {
		if got := partOf(api.Event{Kind: api.EventKindSystem, Event: &x[0], Name: &x[1], Text: &x[2]}); string(got) != x[3] {
			t.Errorf("%v is in %q", x, got)
		}
	}
}

func TestServicesAreApart(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	l.System(events.Event{Time: at, Kind: "link-down", Name: "eth0", Text: "Interface eth0 is down"})
	did := Did(api.AuditEntry{Time: at, User: "ann", Action: "Sign in", Ok: false})
	l.Services.Add(did)
	said := api.Event{Time: at.Add(-time.Hour), Kind: api.EventKindService, Part: model.Ptr(api.LogPartDhcp), Text: model.Ptr("DHCPACK(eth1) 192.168.1.20")}
	if n := len(l.Find(Query{Limit: 9})); n != 1 {
		t.Errorf("the log on the drive has %d entries", n)
	}
	if got := l.Services.Find(Query{Limit: 9, Hide: api.LogPartChanges}); len(got) != 1 || *got[0].Part != api.LogPartInterfaces {
		t.Errorf("without changes: %v", got)
	}
	first := l.Services.Find(Query{Limit: 9})
	l.Services.Fill([]api.Event{did, said}, func(e api.Event) bool { return e.Kind == api.EventKindSystem })
	got := l.Services.Find(Query{Limit: 9})
	if len(got) != 3 || *got[2].Part != api.LogPartDhcp || got[0].Id <= got[1].Id || got[1].Id <= got[2].Id {
		t.Fatalf("after filling: %v", got)
	}
	if got[0].Id != first[0].Id {
		t.Errorf("the newest entry has number %d and had %d, so an open page shows it twice", got[0].Id, first[0].Id)
	}
	if n := len(l.Services.Find(Query{Limit: 9, Part: api.LogPartDhcp, Search: "192.168.1.20"})); n != 1 {
		t.Errorf("found %d of DHCP", n)
	}
}
