package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestFeedsAndSources(t *testing.T) {
	a := func(catalog string, format api.AddressFormat, url, user, key, header string) api.Address {
		x := api.Address{Name: "x", Type: api.AddressTypeFeed, Url: &url, Username: &user, Key: &key, KeyHeader: &header, Format: &format}
		if catalog != "" {
			x.Catalog = Ptr(api.AddressCatalog(catalog))
		}
		return x
	}
	for name, x := range map[string]struct {
		a    api.Address
		want string // part of the problem
	}{
		"own list":          {a("", "", "http://x.example/l", "", "", ""), ""},
		"own with key":      {a("", "list", "https://x.example/l", "", "k", "X-Key"), ""},
		"key in the open":   {a("", "", "http://x.example/l", "", "k", ""), "Use https"},
		"host as a header":  {a("", "", "https://x.example/l", "", "k", "Host"), "not a header"},
		"two lines":         {a("", "", "https://x.example/l", "", "k\r\nX: y", ""), "characters"},
		"taxii":             {a("", "taxii", "https://x.example/c/", "u", "k", ""), ""},
		"misp without key":  {a("", "misp", "https://x.example", "", "", ""), "MISP needs"},
		"abuseipdb":         {a("abuseipdb", "", "", "", "k", ""), ""},
		"abuseipdb no key":  {a("abuseipdb", "", "", "", "", ""), "needs your key"},
		"crowdsec":          {a("crowdsec", "", "https://x.example/c", "u", "k", ""), ""},
		"crowdsec no url":   {a("crowdsec", "", "", "u", "k", ""), "address of your integration"},
		"spamhaus with url": {a("spamhaus-drop", "", "https://x.example", "", "", ""), "either a ready-made list or a URL"},
		"spamhaus with key": {a("spamhaus-drop", "", "", "", "k", ""), "needs no key"},
		"key for a host":    {api.Address{Name: "x", Type: api.AddressTypeStatic, Values: &[]string{"192.0.2.1"}, Key: Ptr("k")}, "Only a feed"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, Config{Addresses: []api.Address{x.a}}, "addresses", x.want) })
	}
	src := func(catalog, url, key string) api.Ips {
		x := api.IpsSource{Name: "s", Url: url}
		if catalog != "" {
			x.Catalog = Ptr(api.IpsSourceCatalog(catalog))
		}
		if key != "" {
			x.Key = &key
		}
		return api.Ips{Sources: &[]api.IpsSource{x}}
	}
	category := func(x api.IpsCategory) api.Ips { return api.Ips{Categories: &[]api.IpsCategory{x}} }
	for name, x := range map[string]struct {
		ips  api.Ips
		want string
	}{
		"url":               {src("", "https://x.example/r", ""), ""},
		"nothing":           {src("", "", ""), "Enter an http"},
		"ready-made":        {src("sslbl", "", ""), ""},
		"pro":               {src("et-pro", "", "abc123"), ""},
		"pro without key":   {src("et-pro", "", ""), "needs your key"},
		"key with a path":   {src("et-pro", "", "../x"), "only letters"},
		"both":              {src("sslbl", "https://x.example/r", ""), "either a ready-made"},
		"category":          {category(api.IpsCategory{Name: "games", Action: Ptr(api.IpsCategoryActionIgnore)}), ""},
		"category no limit": {category(api.IpsCategory{Name: "games"}), "Choose an action or zones"},
		"category name":     {category(api.IpsCategory{Name: "A Trojan", Action: Ptr(api.IpsCategoryActionIgnore)}), "not the name"},
		"category zone":     {category(api.IpsCategory{Name: "games", Zones: &[]string{"kids"}}), "no zone"},
	} {
		t.Run(name, func(t *testing.T) { expect(t, Config{Ips: &x.ips}, "ips", x.want) })
	}
}

// expect checks what Validate says about one part of c.
func expect(t *testing.T, c Config, part, want string) {
	t.Helper()
	var got []string
	for _, p := range Validate(c) {
		if p.Path[0] == part {
			got = append(got, p.Message)
		}
	}
	if (want == "") != (len(got) == 0) || want != "" && !strings.Contains(strings.Join(got, "\n"), want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
