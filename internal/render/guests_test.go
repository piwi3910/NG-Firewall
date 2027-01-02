package render

import (
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestGuests(t *testing.T) {
	static := api.InterfaceModeStatic
	c := model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: static, Addresses: &[]string{"192.0.2.1/24"}}, {Name: "wan0", Type: "ethernet", Mode: static}},
		Zones:      []api.Zone{{Name: "guest", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"dns"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Addresses:  []api.Address{{Name: "shop", Type: api.AddressTypeStatic, Values: &[]string{"192.0.2.80"}}},
		Devices:    []api.Device{{Name: "printer", Macs: &[]string{"02:00:00:00:00:09"}}},
		Dhcp:       []api.DhcpServer{{Interface: "lan0", Start: "192.0.2.10", End: "192.0.2.20"}},
		GuestAccess: &api.GuestAccess{
			Enabled: model.Ptr(true), Zones: &[]string{"guest"}, Methods: &[]api.GuestAccessMethods{"terms"}, Allow: &[]string{"shop"},
			Devices: &[]string{"printer"}, Certificate: model.Ptr("page"),
		},
		Certificates: &[]api.Certificate{{Name: "page", Domains: []string{"guest.example.com"}}},
	}
	r := Render(c, objects.Contents{})
	*r.Guests = []SignedIn{{"02:00:00:00:00:01", time.Now().Add(time.Hour)}, {"02:00:00:00:00:02", time.Now().Add(-time.Hour)}}
	rules := r.Ruleset(nil)
	for _, want := range []string{
		"02:00:00:00:00:01 timeout 35", "ether saddr { 02:00:00:00:00:09 } return", "ip daddr @a4_shop return", "set a4_shop {",
		`iifname { "lan0" } ct direction original jump guest_forward`, `iifname { "lan0" } tcp dport 80 fib daddr type != local jump guest_page`,
		`iifname { "lan0" } tcp dport { 28006, 28007 } accept`, "redirect to :28006",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q in\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "00:02 timeout") {
		t.Error("a device whose time is over is let through")
	}
	if gate, known := strings.Index(rules, "jump guest_forward"), strings.Index(rules, "jump fast_path"); known >= 0 && gate > known {
		t.Error("known connections pass before the check")
	}
	names := r.Files[DnsmasqFile].Content
	for _, want := range []string{"host-record=guest.example.com,192.0.2.1\n", "114,https://guest.example.com:28007/api"} {
		if !strings.Contains(names, want) {
			t.Errorf("no %q in\n%s", want, names)
		}
	}
	c.GuestAccess.Enabled = nil
	r = Render(c, objects.Contents{})
	if s := r.Ruleset(nil) + r.Files[DnsmasqFile].Content; strings.Contains(s, "guests") || strings.Contains(s, "guest_") || strings.Contains(s, "2800") {
		t.Error("something is left when it is off:\n" + s)
	}
}
