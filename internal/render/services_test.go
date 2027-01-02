package render

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestKnownServicesInPolicies(t *testing.T) {
	c := home()
	c.Services = nil
	c.Policies = []api.Policy{{Name: "p", From: "in", To: model.Firewall, Services: &[]string{"ipsec", "pptp", "rdp"}, Action: api.PolicyActionAllow}}
	contains(t, Ruleset(model.Effective(c), objects.Contents{}, nil),
		"tcp dport { 1723, 3389 } ", "udp dport { 500, 3389, 4500 } ", "meta l4proto esp ", "meta l4proto gre ")
}
