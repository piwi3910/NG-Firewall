package central

import (
	"context"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestAddressPlan(t *testing.T) {
	hub, _ := newHub(t)
	a, b := start(t, t.TempDir(), &machine{}), start(t, t.TempDir(), &machine{})
	a.Uses = func(context.Context) []api.AddressUse {
		return []api.AddressUse{{Address: "10.1.0.5", Kind: "lease", Name: "tv"}}
	}
	a.join(hub, "a")
	b.join(hub, "b")
	hub.set("subnet block-a prefix 10.1.0.0/16", "subnet block-a firewall a", "allocation nas subnet block-a address 10.1.0.9")
	for _, x := range []*box{a, b} {
		eventually(t, "plan", func() bool { return len(model.List(x.config().Allocations)) == 1 })
		x.kept()
	}

	// What the server planned stays. The firewall can add to it.
	if err := a.try("subnet lan-a prefix 10.1.1.0/24", "allocation printer subnet lan-a address 10.1.1.7"); err != nil {
		t.Error(err)
	}
	d := a.engine.Draft()
	(*d.Config.Subnets)[0].Prefix = "10.9.0.0/16"
	if _, err := a.engine.SetDraft(d.Revision, d.Config, a.Guard); err == nil {
		t.Error("a planned subnet could be changed on a firewall")
	}

	uses, missing := hub.AddressUses(t.Context(), true)
	if len(uses) != 1 || model.Str(uses[0].Firewall) != "a" || len(missing) != 1 || missing["b"] == "" {
		t.Errorf("uses %+v, missing %v", uses, missing)
	}
	// The last answer counts while the firewall is away.
	a.stop()
	eventually(t, "a gone", func() bool { return !hub.Status().Firewalls[0].Connected })
	uses, missing = hub.AddressUses(t.Context(), true)
	if len(uses) != 1 || missing["a"] == "" {
		t.Errorf("away: uses %+v, missing %v", uses, missing)
	}

	hub.set("delete subnet block-a", "delete allocation nas")
	eventually(t, "plan gone", func() bool { return len(model.List(b.config().Subnets)) == 0 })
}
