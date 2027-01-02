package server

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// school lets children reach some sites always, and everything outside lessons.
const school = `{
	"system": {"hostname": "fw", "timezone": "Asia/Dubai"},
	"interfaces": [
		{"name": "eth0", "type": "ethernet", "mode": "dhcp"},
		{"name": "eth1", "type": "ethernet", "mode": "static", "addresses": ["192.168.30.1/24"]},
		{"name": "eth2", "type": "ethernet", "mode": "static", "addresses": ["192.168.1.1/24"]}],
	"zones": [{"name": "outside", "interfaces": ["eth0"]}, {"name": "kids", "interfaces": ["eth1"]}, {"name": "inside", "interfaces": ["eth2"], "access": ["https"]}],
	"addresses": [{"name": "school-sites", "type": "static", "values": ["203.0.113.0/24"]}],
	"timeRanges": [{"name": "free-time", "periods": [
		{"name": "afternoon", "days": ["monday", "tuesday", "wednesday", "thursday", "friday"], "start": "15:30", "end": "20:00"},
		{"name": "weekend", "days": ["saturday", "sunday"]}]}],
	"ruleSets": [{"name": "base", "policies": [{"name": "dns", "from": "", "to": "", "services": ["dns"], "action": "allow", "log": true, "logKeyword": "names"}]}],
	"standards": [{"name": "kids", "from": "kids", "to": "outside", "logKeyword": "refused"}],
	"policies": [
		{"name": "kids-base", "from": "kids", "to": "outside", "action": "apply", "ruleSet": "base"},
		{"name": "kids-school", "from": "kids", "to": "outside", "destinations": ["school-sites"], "action": "allow"},
		{"name": "kids-free", "from": "kids", "to": "outside", "during": ["free-time"], "action": "allow"},
		{"name": "inside", "from": "inside", "to": "outside", "action": "allow", "log": true, "logKeyword": "debug1"}]
}`

func schoolConfig(t *testing.T) model.Config {
	t.Helper()
	var c model.Config
	if err := json.Unmarshal([]byte(school), &c); err != nil {
		t.Fatal(err)
	}
	model.Modernize(&c)
	if p := model.Validate(c); len(p) > 0 {
		t.Fatalf("problems: %v", p)
	}
	return c
}

func TestConnectionsEndWithTheTimeOfTheirPolicy(t *testing.T) {
	c := model.Effective(schoolConfig(t))
	dubai := time.FixedZone("Dubai", 4*3600)
	now := time.Date(2027, 1, 4, 19, 59, 30, 0, dubai) // a Monday
	open := []diag.Tracked{
		{Protocol: "tcp", Source: netip.MustParseAddr("192.168.30.5"), Dest: netip.MustParseAddr("198.51.100.7"), DstPort: 443},
		{Protocol: "tcp", Source: netip.MustParseAddr("192.168.1.5"), Dest: netip.MustParseAddr("198.51.100.7"), DstPort: 443},
	}
	var cut []string
	refreshed := 0
	r, _ := ipset.Parse("203.0.113.0/24")
	h := &Hours{
		contents:   func(model.Config) objects.Contents { return objects.Contents{"school-sites": {r}} },
		neighbours: func(context.Context) map[string]string { return nil },
		cut: func(_ context.Context, match func(diag.Tracked) bool) ([]diag.Tracked, error) {
			for _, e := range open {
				if match(e) {
					cut = append(cut, e.Source.String())
				}
			}
			return nil, nil
		},
		refresh: func() { refreshed++ },
		now:     func() time.Time { return now },
	}
	step := func(after time.Duration, want ...string) {
		t.Helper()
		now, cut = now.Add(after), nil
		h.Follow(t.Context(), c)
		if !slices.Equal(cut, want) {
			t.Errorf("%s: ended the connections of %v, want %v", now.Format("Mon 15:04"), cut, want)
		}
	}
	step(0)
	step(20 * time.Second)
	step(20*time.Second, "192.168.30.5") // the evening begins
	step(20 * time.Second)
	if refreshed != 0 {
		t.Errorf("worked out the moments %d times without a reason", refreshed)
	}
	step(19*time.Hour + 40*time.Minute) // more is allowed again, which ends nothing
	if refreshed != 1 {
		t.Errorf("worked out the moments %d times after a jump of the clock, want 1", refreshed)
	}
}

func TestHoldsOnSchoolDaysAndWeekends(t *testing.T) {
	c := schoolConfig(t)
	dubai := time.FixedZone("Dubai", 4*3600)
	for at, want := range map[time.Time]bool{
		time.Date(2027, 1, 4, 10, 0, 0, 0, dubai):  false, // Monday, lessons
		time.Date(2027, 1, 4, 15, 30, 0, 0, dubai): true,
		time.Date(2027, 1, 4, 20, 0, 0, 0, dubai):  false,
		time.Date(2027, 1, 2, 10, 0, 0, 0, dubai):  true, // Saturday
		time.Date(2027, 1, 3, 23, 59, 0, 0, dubai): true,
		time.Date(2027, 1, 4, 0, 0, 0, 0, dubai):   false,
	} {
		if got := model.Holds(c, &[]string{"free-time"}, at); got != want {
			t.Errorf("%s: holds %v, want %v", at.Format("Mon 15:04"), got, want)
		}
	}
}

func TestKeywordOfAnEntry(t *testing.T) {
	k := NewKeywords()
	k.Running(model.Effective(schoolConfig(t)))
	for _, x := range []struct{ policy, in, out, want string }{
		{"inside", "eth2", "eth0", "debug1"},
		{"kids-base.dns", "eth1", "eth0", "names"},
		{"", "eth1", "eth0", "refused"},
		{"", "eth2", "eth0", ""},
		{"", "eth1", "", ""},
		{"kids-school", "eth1", "eth0", ""},
	} {
		if got := k.Of(x.policy, x.in, x.out); got != x.want {
			t.Errorf("policy %q from %s to %s: keyword %q, want %q", x.policy, x.in, x.out, got, x.want)
		}
	}
}

func TestPoliciesOfARuleSetHaveTheirOwnCount(t *testing.T) {
	counts := map[string]int64{"kids-base.dns": 7, "kids-school": 2}
	got := map[string]int64{}
	var names []string
	for _, s := range policyStatus(schoolConfig(t), func(n string) (int64, bool) { v, ok := counts[n]; return v, ok }) {
		got[s.Name] = s.Matches
		names = append(names, s.Name)
	}
	if want := []string{"kids-base", "kids-base.dns", "kids-school"}; !slices.Equal(names, want) || got["kids-base"] != 7 {
		t.Errorf("got %v %v, want %v with 7 for the place of the set", names, got, want)
	}
}
