package central

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func old(t *testing.T, text string) conf.Tree {
	t.Helper()
	tr := conf.Tree{}
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		ws, err := conf.Split(l)
		if err == nil {
			err = conf.SetOlder(tr, ws)
		}
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	return tr
}

// The server still has earlier software, and this firewall was just updated.
func TestServerWithEarlierSoftware(t *testing.T) {
	local, err := conf.ToTree(written(t))
	if err != nil {
		t.Fatal(err)
	}
	delete(local, "standards")
	for _, l := range strings.Split(`policy web from outside to inside destination nas service https action allow
address nas value 192.168.1.10
policy late from inside to outside action deny
source-nat partner to outside source nas address 203.0.113.9
source-nat internet to outside
destination-nat web from outside protocol tcp port 443 target nas
route-policy cameras from inside gateway 198.51.100.1`, "\n") {
		ws, _ := conf.Split(l)
		if err := conf.SetOlder(local, ws); err != nil {
			t.Fatal(err)
		}
	}
	own, err := conf.FromTree(local)
	if err != nil {
		t.Fatal(err)
	}
	b := Bundle{Format: format, Enforced: old(t, `policy base from inside to outside service dns action allow
source-nat internet to outside ipv6 true
source-nat office to outside source branch address 203.0.113.5
address branch value 10.2.0.0/16
route-policy branch from inside source branch gateway 198.51.100.2
published-service shop from outside mode tcp port 8443
published-service shop server one address 192.168.1.20 port 443`), Defaults: old(t, `source-nat spare to dmz`)}
	if err := b.known(); err != nil {
		t.Fatal(err)
	}
	// This is what the earlier software did.
	whole, _ := conf.ToTree(own)
	var placed []Placed
	mix(shareable, whole, b.Enforced, true, nil, &placed)
	mix(shareable, whole, b.Defaults, false, nil, &placed)
	stored, err := conf.FromTree(whole)
	if err != nil {
		t.Fatal(err)
	}

	model.Modernize(&own)
	fresh, records := put(t, b, own, nil)
	if model.Legacy(fresh) || len(model.List(fresh.ServerPools)) != 1 {
		t.Errorf("not converted: %+v", fresh)
	}
	back, _ := put(t, bundle(t), fresh, records)
	same(t, "taking it away", own, back)

	renewed, err := renew(stored, placed, b)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := json.Marshal(renewed)
	renewed = nil
	if err := json.Unmarshal(j, &renewed); err != nil {
		t.Fatal(err)
	}
	now := model.Clone(stored)
	model.Modernize(&now)
	after, _ := put(t, b, now, renewed)
	same(t, "what the server wants, after the update", fresh, after)
	back, _ = put(t, bundle(t), now, renewed)
	same(t, "taking away what came before the update", own, back)
}

// Software that does not know a part must keep what it has.
func TestNewPartsAreNotIgnored(t *testing.T) {
	b := bundle(t, shared+"standard internet to outside sender use outgoing")
	n := *shareable
	n.Children = nil
	for _, c := range shareable.Children {
		if c.JSON != "standards" {
			n.Children = append(n.Children, c)
		}
	}
	if u := unknown(&n, b.Enforced); u != "standards" {
		t.Errorf("got %q", u)
	}
}
