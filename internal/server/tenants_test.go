package server

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestTenantStatus(t *testing.T) {
	yes := model.Ptr(true)
	c := model.Config{
		Zones:      []api.Zone{{Name: "lan"}, {Name: "wan"}},
		Decryption: &api.Decryption{Enabled: yes, ExceptHosts: &[]string{"slack.com", "mail.google.com"}},
		TenantRestrictions: &[]api.TenantRestriction{
			{Name: "work", Services: &[]api.TenantService{
				{Service: "google", Tenants: &[]string{"example.com"}}, {Service: "slack", Tenants: &[]string{"T1"}},
				{Service: "github", Tenants: &[]string{"e"}}, {Service: "claude", Tenants: &[]string{"x"}}, {Service: "notion", Disabled: yes},
			}},
			{Name: "spare", Services: &[]api.TenantService{{Service: "github", Tenants: &[]string{"e"}}}},
		},
		Policies: []api.Policy{{Name: "p", From: "lan", To: "wan", Action: api.PolicyActionAllow, TenantRestriction: model.Ptr("work")}},
	}
	d := api.DecryptionStatus{Running: true, Authority: &api.DecryptionAuthority{}, Learned: []api.DecryptionRefusal{{Host: "api.github.com"}}}
	check := func(c model.Config, d api.DecryptionStatus, want ...api.TenantServiceStatusState) {
		t.Helper()
		var got []api.TenantServiceStatusState
		for _, r := range tenantStatus(c, d) {
			for _, s := range r.Services {
				got = append(got, s.State)
			}
		}
		for i := range want {
			if len(got) != len(want) || got[i] != want[i] {
				t.Fatalf("got %v, want %v", got, want)
			}
		}
	}
	check(c, d, "partial", "not-decrypted", "partial", "enforced", "disabled", "unused")
	d.Running = false
	check(c, d, "not-decrypted", "not-decrypted", "not-decrypted", "not-decrypted", "disabled", "unused")
	c.Decryption = nil
	check(c, d, "not-decrypted", "not-decrypted", "not-decrypted", "not-decrypted", "disabled", "not-decrypted")
}
