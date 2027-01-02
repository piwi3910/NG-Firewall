package objects

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestObjectsThatRecognise(t *testing.T) {
	changes := 0
	path := filepath.Join(t.TempDir(), "objects.json")
	m := New(path, func() { changes++ })
	m.run = func(context.Context, ...string) ([]byte, error) {
		return []byte(`[{"dst":"192.168.1.1","lladdr":"02:00:00:00:00:01"},{"dst":"192.168.1.2","lladdr":"02:00:00:00:00:02"},{"dst":"192.168.1.3","lladdr":"02:00:00:00:00:03"},{"dst":"192.168.1.4","lladdr":"02:00:00:00:00:04"}]`), nil
	}
	found := []Found{
		{"02:00:00:00:00:01", "phone", "android"},
		{"02:00:00:00:00:02", "tablet", "android"}, // named below as a phone
		{"02:00:00:00:00:03", "phone", "android"},  // named below as something else
		{"02:00:00:00:00:04", "", ""},
	}
	m.Found = func() []Found { return found }
	phone, tv := api.DeviceKindPhone, api.DeviceKindTv
	c := model.Config{
		Devices: []api.Device{{Name: "a", Macs: &[]string{"02:00:00:00:00:02"}, Kind: &phone}, {Name: "b", Macs: &[]string{"02:00:00:00:00:03"}, Kind: &tv},
			{Name: "far", Addresses: &[]string{"10.0.0.9"}, Kind: &phone, System: model.Ptr(api.DeviceSystemAndroid)}, {Name: "x", Macs: &[]string{"02:00:00:00:00:04"}}},
		Addresses: []api.Address{
			{Name: "phones", Type: "device", Kinds: &[]api.DeviceKind{"phone"}, Systems: &[]api.DeviceSystem{"android"}},
			{Name: "macs", Type: "device", Systems: &[]api.DeviceSystem{"macos"}},
			{Name: "both", Type: "device", Systems: &[]api.DeviceSystem{"macos"}, Devices: &[]string{"x"}},
			{Name: "g", Type: "group", Members: &[]string{"phones", "s"}},
			{Name: "s", Type: "static", Values: &[]string{"192.0.2.1"}},
			{Name: "gs", Type: "group", Members: &[]string{"s"}},
		},
	}
	m.Define(c)
	m.refreshDue(t.Context())
	check := func(m *Manager, want map[string]string) {
		t.Helper()
		l := m.Resolve(c)
		for name, w := range want {
			if got := strings.Join(words(l[name]), " ") + fmt.Sprint(l.MACs(c, name)); got != w {
				t.Errorf("%s has %s and not %s", name, got, w)
			}
		}
	}
	want := map[string]string{
		"phones": "10.0.0.9 192.168.1.1-192.168.1.2[02:00:00:00:00:01 02:00:00:00:00:02]",
		"macs":   "[]",
		"both":   "192.168.1.4[02:00:00:00:00:04]",
		"g":      "10.0.0.9 192.0.2.1 192.168.1.1-192.168.1.2[02:00:00:00:00:01 02:00:00:00:00:02]",
	}
	check(m, want)
	// After a restart they hold at once.
	again := New(path, func() {})
	again.Define(c)
	check(again, want)

	before := changes
	found = append(found, Found{"02:00:00:00:00:05", "phone", "android"}) // no IP address yet
	for _, l := range m.objects {
		l.next = l.updated
	}
	m.refreshDue(t.Context())
	if changes != before+1 {
		t.Error("the rules are not told")
	}
	check(m, map[string]string{"phones": "10.0.0.9 192.168.1.1-192.168.1.2[02:00:00:00:00:01 02:00:00:00:00:02 02:00:00:00:00:05]"})

	for _, s := range m.Status("") {
		if live := s.Name != "s" && s.Name != "gs"; s.Live != live || s.Origin == "" {
			t.Errorf("%+v", s)
		}
	}
}

func TestOrigin(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "objects.json"), func() {})
	m.Define(model.Config{Addresses: []api.Address{{Name: "pods", Type: "dynamic"}, {Name: "bad", Type: "dynamic"}}, Policies: []api.Policy{{Name: "scan", AddSourceTo: model.Ptr("bad")}}})
	m.Credit("pods", "k8s")
	if a, b := m.Status("pods")[0], m.Status("bad")[0]; a.Origin != "Filled by k8s through the API" || b.Origin != "Filled by the policy scan" {
		t.Error(a.Origin, b.Origin)
	}
	m.Define(model.Effective(model.Config{Subnets: &[]api.Subnet{{Name: "lan", Prefix: "10.1.0.0/24"}}, Allocations: &[]api.Allocation{{Name: "nas", Subnet: "lan", Address: "10.1.0.10"}}}))
	if a, b := m.Status("lan")[0], m.Status("nas")[0]; a.Origin != "IPAM, as a subnet" || b.Origin != "IPAM, in the subnet lan" {
		t.Error(a.Origin, b.Origin)
	}
}
