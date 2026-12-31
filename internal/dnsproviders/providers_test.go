package dnsproviders

import (
	"regexp"
	"testing"
)

func TestList(t *testing.T) {
	if len(All()) < 200 {
		t.Fatalf("only %d providers", len(All()))
	}
	word := regexp.MustCompile(`^[a-z0-9-]+$`)
	seen := map[string]bool{}
	for _, p := range All() {
		if !word.MatchString(p.Code) || p.Name == "" || seen[p.Code] {
			t.Errorf("provider %q %q", p.Code, p.Name)
		}
		seen[p.Code] = true
		if p.Token != nil && (!p.Token.Secret || p.Token.Env == "") {
			t.Errorf("%s: its token is not a secret", p.Code)
		}
		if p.Token == nil && len(p.Settings) == 0 {
			t.Errorf("%s needs nothing", p.Code)
		}
		names := map[string]bool{}
		for _, s := range p.Settings {
			if !word.MatchString(s.Name) || s.Env == "" || s.Label == "" || names[s.Name] {
				t.Errorf("%s: setting %+v", p.Code, s)
			}
			names[s.Name] = true
		}
	}
	// Configurations have these names.
	for _, n := range []string{"cloudflare", "digitalocean", "duckdns", "gandi", "hetzner", "rfc2136"} {
		if p, ok := Find(n); !ok || p.Token == nil {
			t.Errorf("%s no longer works with a token", n)
		}
	}
	for n, want := range map[string]string{"route53": "aws-access-key-id", "azuredns": "azure-client-secret", "gcloud": "gce-service-account-file", "ovh": "ovh-endpoint", "namecheap": "namecheap-api-key"} {
		if p, _ := Find(n); p.Code == "" {
			t.Errorf("%s is missing", n)
		} else if _, ok := p.Setting(want); !ok {
			t.Errorf("%s has no %s", n, want)
		}
	}
}
