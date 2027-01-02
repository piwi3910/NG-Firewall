package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func isolated() model.Config {
	return model.Config{
		Interfaces: []api.Interface{
			{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}},
			{Name: "home", Type: api.InterfaceTypeBridge, Members: &[]string{"lan0"}, Addresses: &[]string{"192.168.1.1/24"}},
		},
		Zones: []api.Zone{{Name: "apps", Interfaces: []string{"apps"}}, {Name: "inside", Interfaces: []string{"home"}, Access: &[]api.ZoneAccess{"https", "ssh"}}},
		Containers: &[]api.Container{
			{Name: "web", Image: "x", Interface: "apps", Address: "192.168.50.10", Description: model.Ptr("From a Helm chart, pod shop/web")},
			{Name: "db", Image: "x", Interface: "apps", Address: "192.168.50.11", Description: model.Ptr("From a Helm chart, pod shop/db")},
			{Name: "other", Image: "x", Interface: "apps", Address: "192.168.50.12", VirtualFunctions: &[]api.ContainerVirtualFunction{{Name: "fast", Interface: "lan0"}}},
			{Name: "near", Image: "x", Interface: "home", Address: "192.168.1.12"},
		},
		VirtualMachines: &[]api.VirtualMachine{{Name: "router", Interface: "home", Address: "192.168.1.13", OtherAddresses: model.Ptr(true)}},
	}
}

func TestAppsAreKeptApart(t *testing.T) {
	c := isolated()
	at := Attachments(c)
	for pod, apart := range map[string]bool{"web-0": true, "other-0": true, "near-0": false, "virt-launcher-router": false} {
		if a := at[pod]; a.Apart != apart || a.MAC == "" || a.Free != (pod == "virt-launcher-router") {
			t.Errorf("%s: %+v", pod, a)
		}
	}
	rules := Ruleset(c, nil, nil)
	for _, want := range []string{
		"192.168.50.10 . 192.168.50.11, 192.168.50.11 . 192.168.50.10 }", ContainerMAC("near-0"), model.MachineAddress((*c.VirtualMachines)[0]), at["other-0"].Functions[0].MAC,
		`iifname != "lo" ip daddr 198.18.0.1 drop`, "ct count over 10000", "ether saddr @app_macs tcp dport { 22, 443",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("%q is missing", want)
		}
	}
	loads(t, rules)
	if strings.Contains(rules, "192.168.50.12 . ") {
		t.Error("an app on its own belongs to a project")
	}
	// What the zone may use comes after what is refused to apps.
	if i, j := strings.Index(rules, "ether saddr @app_macs tcp dport"), strings.LastIndex(rules, "chain forward"); i < 0 || i > j && j > 0 && strings.Index(rules, "chain input") < j {
		t.Error("the order of the rules")
	}
	c.Containers, c.VirtualMachines = nil, nil
	if rules := Ruleset(c, nil, nil); strings.Contains(rules, "app_") || strings.Contains(rules, PlatformAddress) {
		t.Error("rules for apps without any")
	}
}
