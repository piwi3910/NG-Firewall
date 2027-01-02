package services

import (
	"regexp"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsproviders"
)

func TestServices(t *testing.T) {
	if len(All) < 85 {
		t.Errorf("only %d services", len(All))
	}
	word := regexp.MustCompile(`^[a-z0-9-]+$`)
	field := regexp.MustCompile(`\{([a-z0-9]+)(\|[a-z]*)?\}`)
	seen := map[string]bool{}
	for _, s := range All {
		if !word.MatchString(s.Code) || s.Name == "" || seen[s.Code] || seen[s.Name] || (s.URL == "" && !s.Generic()) {
			t.Errorf("service %q %q", s.Code, s.Name)
		}
		seen[s.Code], seen[s.Name] = true, true
		all := s.Update + s.Basic + s.Header
		used := map[string]bool{}
		for _, m := range field.FindAllStringSubmatch(all, -1) {
			used[m[1]] = true
		}
		if s.Update != "" {
			if !strings.HasPrefix(s.Update, "https://") {
				t.Errorf("%s sends the password without encryption", s.Code)
			}
			for f, asked := range map[string]bool{"username": s.Username != nil, "password": s.Password != nil, "record": s.Record != nil, "server": s.Server != nil} {
				if used[f] != asked {
					t.Errorf("%s: %s is asked %v and used %v", s.Code, f, asked, used[f])
				}
			}
			if v6 := used["ip6"] || used["ips"] || used["addr"]; v6 == s.NoIPv6 && !s.NoIPv6 {
				t.Errorf("%s never sends the IPv6 address", s.Code)
			}
			if !used["ip"] && !used["ips"] && !used["addr"] {
				t.Errorf("%s never sends the IPv4 address", s.Code)
			}
		}
		if s.Account == "" {
			if s.AccountOnly {
				t.Errorf("%s has no account", s.Code)
			}
			continue
		}
		p, ok := dnsproviders.Find(s.Account)
		if !ok {
			t.Errorf("%s: there is no DNS provider %s", s.Code, s.Account)
			continue
		}
		if s.Password != nil && s.AccountPassword == "" && p.Token == nil {
			t.Errorf("%s: %s has no token", s.Code, s.Account)
		}
		for _, n := range []string{s.AccountUsername, s.AccountPassword, s.AccountAddress} {
			if _, ok := p.Setting(n); n != "" && !ok {
				t.Errorf("%s: %s has no setting %s", s.Code, s.Account, n)
			}
		}
	}
	for _, c := range []string{Cloudflare, DynDNS, URL} { // configurations have these
		if _, ok := Find(c); !ok {
			t.Errorf("%s is missing", c)
		}
	}
}
