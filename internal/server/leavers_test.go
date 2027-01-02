package server

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestConnectionsEndWithAccess(t *testing.T) {
	known := identity.New(func() {})
	known.Set("vpn", []identity.Entry{{Addr: netip.MustParseAddr("10.9.0.2"), User: "ann"}, {Addr: netip.MustParseAddr("10.9.0.3"), User: "ben"}})
	all := []string{"10.9.0.2", "10.9.0.3", "192.168.1.5", "192.168.1.6"}
	var ended []string
	l := &Leavers{
		contents: func(c model.Config) objects.Contents {
			return objects.Contents{render.PolicyUsers("vpn"): known.Resolve(c, c.Policies[0])}
		},
		neighbours: func(context.Context) map[string]string {
			return map[string]string{"192.168.1.5": "02:00:00:00:00:0a", "192.168.1.6": "02:00:00:00:00:0b", "fe80::1": "02:00:00:00:00:0c"}
		},
		cut: func(_ context.Context, match func(netip.Addr) bool) error {
			for _, a := range all {
				if match(netip.MustParseAddr(a)) {
					ended = append(ended, a)
				}
			}
			return nil
		},
	}
	c := model.Config{
		Users:    []api.User{{Name: "ann"}, {Name: "ben"}},
		Devices:  []api.Device{{Name: "tablet", User: model.Ptr("ann"), Macs: &[]string{"02:00:00:00:00:0A"}}, {Name: "pc", User: model.Ptr("ben"), Macs: &[]string{"02:00:00:00:00:0b"}}},
		Policies: []api.Policy{{Name: "vpn", From: "inside", To: "outside", Action: "allow", Users: &[]string{"ann", "ben"}}},
	}
	look := func(want ...string) {
		t.Helper()
		ended = nil
		l.Follow(t.Context(), c)
		if !slices.Equal(ended, want) {
			t.Errorf("ended %v, want %v", ended, want)
		}
	}
	look()
	look()
	c.Users = []api.User{{Name: "ann", Disabled: model.Ptr(true)}, {Name: "ben"}}
	look("10.9.0.2", "192.168.1.5")
	look("10.9.0.2", "192.168.1.5") // once more, in case the rules were behind
	look()
	known.Set("vpn", nil)
	look("10.9.0.3")
	c.Policies = nil
	look("10.9.0.3")
	look()
}
