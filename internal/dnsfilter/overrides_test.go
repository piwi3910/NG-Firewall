package dnsfilter

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestOverrides(t *testing.T) {
	dir := t.TempDir()
	m := New(dir)
	soon := time.Now().Add(time.Hour)
	allow, block := api.ThreatOverrideActionAllow, api.ThreatOverrideActionBlock
	c := model.Config{
		DnsFilter: &api.DnsFilter{Enabled: model.Ptr(true), Allow: &[]string{"own.example"}, Groups: &[]api.DnsGroup{{Name: "kids", Allow: &[]string{"school.example"}}}},
		ThreatBlocking: &api.ThreatBlocking{Overrides: &[]api.ThreatOverride{
			{Value: "Good.example.", Action: allow, Until: &soon}, {Value: "bad.example", Action: block}, {Value: "fine.bad.example", Action: allow},
			{Value: "old.example", Action: block, Until: model.Ptr(time.Now().Add(-time.Hour))}, {Value: "198.51.100.1", Action: block}}},
	}
	m.Running(c)
	m.restop(t.Context())
	want := []string{"own.example", "good.example", "fine.bad.example"}
	if l := *m.settings().Allow; !slices.Equal(l, want) {
		t.Error(l)
	}
	if l := *(*m.settings().Groups)[0].Allow; !slices.Equal(l, []string{"school.example", "good.example", "fine.bad.example"}) {
		t.Error(l)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, render.DnsStoppedName)); string(b) != "server=/bad.example/\nserver=/fine.bad.example/#\n" {
		t.Errorf("%q", b)
	}
	if !slices.Contains(*m.own.Load(), "bad.example") {
		t.Error("the filter does not ask the firewall about a blocked domain")
	}
	// The screens of the filter show them, but they stay where they are.
	d := settings(*m.settings(), nil)
	d.Allowlist = append(d.Allowlist, "new.example")
	f := adopt(*c.DnsFilter, m.without(d, *c.DnsFilter))
	if l := *f.Allow; !slices.Equal(l, []string{"own.example", "new.example"}) || !slices.Equal(*(*f.Groups)[0].Allow, []string{"school.example"}) {
		t.Error(l, *(*f.Groups)[0].Allow)
	}
	// The time is over.
	m.overrides[0].Until = model.Ptr(time.Now().Add(-time.Second))
	m.restop(t.Context())
	if l := *m.settings().Allow; !slices.Equal(l, []string{"own.example", "fine.bad.example"}) {
		t.Error(l)
	}
	c.DnsFilter = nil
	m.Running(c)
	m.restop(t.Context())
	if b, _ := os.ReadFile(filepath.Join(dir, render.DnsStoppedName)); len(b) != 0 || m.settings() != nil {
		t.Errorf("%q", b)
	}
}
