package model

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/feeds"
)

// DefaultIpsSource is used when the configuration names no signatures.
var DefaultIpsSource = api.IpsSource{Name: "emerging-threats", Url: "https://rules.emergingthreats.net/open/suricata-8.0.0/emerging.rules.tar.gz"}

// IpsSeverities are ordered from the most to the least severe.
var IpsSeverities = []api.IpsSeverity{api.IpsSeverityCritical, api.IpsSeverityMajor, api.IpsSeverityMinor, api.IpsSeverityInformational}

// IpsSettings returns the settings of intrusion prevention with their
// defaults filled in.
func IpsSettings(c Config) api.Ips {
	var s api.Ips
	if c.Ips != nil {
		s = *c.Ips
	}
	if s.BlockSeverity == nil || *s.BlockSeverity == "" {
		s.BlockSeverity = Ptr(api.IpsBlockSeverityMajor)
	}
	if s.OnFailure == nil || *s.OnFailure == "" {
		s.OnFailure = Ptr(api.IpsOnFailureAllow)
	}
	if s.UpdateHours == nil {
		s.UpdateHours = Ptr(24)
	}
	if s.Sources == nil || len(*s.Sources) == 0 {
		s.Sources = &[]api.IpsSource{DefaultIpsSource}
	}
	if s.Exceptions == nil {
		s.Exceptions = &[]api.IpsException{}
	}
	if s.Categories == nil {
		s.Categories = &[]api.IpsCategory{}
	}
	return s
}

// PolicyIps says how the traffic of p is inspected, or is empty.
func PolicyIps(c Config, p api.Policy) api.IpsMode {
	if c.Ips == nil || !Bool(c.Ips.Enabled) || p.Ips == nil || p.Action != api.PolicyActionAllow || p.To == Firewall {
		return ""
	}
	return *p.Ips
}

// AllIpsModes are the kinds of inspection there are.
var AllIpsModes = []api.IpsMode{api.IpsModeBlock, api.IpsModeDetect}

// IpsModes lists the kinds of inspection that policies use. Each runs an
// engine of its own.
func IpsModes(c Config) []api.IpsMode {
	var out []api.IpsMode
	for _, m := range AllIpsModes {
		if slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return !Bool(p.Disabled) && PolicyIps(c, p) == m }) {
			out = append(out, m)
		}
	}
	return out
}

func (v *checker) ips() {
	for _, p := range v.c.Policies {
		if p.Ips == nil {
			continue
		}
		if !p.Ips.Valid() {
			v.add(at("policies", p.Name, "ips"), "Choose detect or block")
		} else if p.Action != api.PolicyActionAllow {
			v.add(at("policies", p.Name, "ips"), "Only traffic that is allowed can be inspected")
		} else if p.To == Firewall {
			v.add(at("policies", p.Name, "ips"), "Traffic to the firewall itself cannot be inspected")
		}
	}
	if v.c.Ips == nil {
		return
	}
	s := *v.c.Ips
	if s.BlockSeverity != nil && *s.BlockSeverity != "" && !s.BlockSeverity.Valid() {
		v.add(at("ips", "blockSeverity"), "%q is not a severity", *s.BlockSeverity)
	}
	if s.OnFailure != nil && *s.OnFailure != "" && !s.OnFailure.Valid() {
		v.add(at("ips", "onFailure"), "Choose allow or deny")
	}
	if s.UpdateHours != nil && (*s.UpdateHours < 1 || *s.UpdateHours > 720) {
		v.add(at("ips", "updateHours"), "Download signatures between every hour and every 720 hours")
	}
	known := map[string]api.Address{}
	for _, a := range v.c.Addresses {
		known[a.Name] = a
	}
	refs(v, known, "address object", List(s.HomeNetworks), at("ips", "homeNetworks"))
	if s.Sources != nil {
		seen := map[string]bool{}
		for _, x := range *s.Sources {
			if !nameRE.MatchString(x.Name) {
				v.add(at("ips", "sources", x.Name), "%q is not a valid name. %s", x.Name, nameRule)
			}
			if seen[x.Name] {
				v.add(at("ips", "sources", x.Name), "%q is used twice", x.Name)
			}
			seen[x.Name] = true
			v.ipsSource(x)
			if x.Catalog != nil && *x.Catalog != "" {
				continue
			}
			if u, err := url.Parse(x.Url); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
				v.add(at("ips", "sources", x.Name, "url"), "Enter an http or https address")
			}
		}
	}
	if s.Exceptions != nil {
		seen := map[string]bool{}
		for _, x := range *s.Exceptions {
			if n, err := strconv.ParseUint(x.Signature, 10, 32); err != nil || n == 0 || strconv.FormatUint(n, 10) != x.Signature {
				v.add(at("ips", "exceptions", x.Signature), "%q is not the number of a signature", x.Signature)
			}
			if seen[x.Signature] {
				v.add(at("ips", "exceptions", x.Signature), "Signature %s is listed twice", x.Signature)
			}
			seen[x.Signature] = true
			if !x.Action.Valid() {
				v.add(at("ips", "exceptions", x.Signature, "action"), "Choose ignore, detect or block")
			}
		}
	}
	if s.Categories != nil {
		zones := map[string]api.Zone{}
		for _, z := range v.c.Zones {
			zones[z.Name] = z
		}
		seen := map[string]bool{}
		for _, x := range *s.Categories {
			p := func(f string) []string { return at("ips", "categories", x.Name, f) }
			if !categoryRE.MatchString(x.Name) {
				v.add(at("ips", "categories", x.Name), "%q is not the name of a category. Use small letters, digits, dots, dashes and underscores", x.Name)
			}
			if seen[x.Name] {
				v.add(at("ips", "categories", x.Name), "Category %s is listed twice", x.Name)
			}
			seen[x.Name] = true
			if x.Action != nil && *x.Action != "" && !x.Action.Valid() {
				v.add(p("action"), "Choose ignore, detect or block")
			}
			refs(v, zones, "zone", List(x.Zones), p("zones"))
			if (x.Action == nil || *x.Action == "") && len(List(x.Zones)) == 0 {
				v.add(at("ips", "categories", x.Name), "Choose an action or zones")
			}
			if x.Action != nil && *x.Action == api.IpsCategoryActionIgnore && len(List(x.Zones)) > 0 {
				v.add(p("zones"), "A category that is ignored has no zones. Choose the zones where to look for it instead")
			}
		}
	}
}

var (
	categoryRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	sourceKeyRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}$`)
)

// ipsSource checks a ready-made source and its key.
func (v *checker) ipsSource(x api.IpsSource) {
	p := func(f string) []string { return at("ips", "sources", x.Name, f) }
	key := Str(x.Key)
	if x.Catalog == nil || *x.Catalog == "" {
		if key != "" {
			v.add(p("key"), "Only a ready-made source has a key")
		}
		return
	}
	f, ok := feeds.FindSignatures(string(*x.Catalog))
	switch {
	case !ok:
		v.add(p("catalog"), "There is no ready-made source %q", *x.Catalog)
	case x.Url != "":
		v.add(p("url"), "Use either a ready-made source or a URL")
	case f.Needs != nil && key == "":
		v.add(p("key"), "%s needs your key, from %s", f.Title, Str(f.KeyPage))
	case f.Needs == nil && key != "":
		v.add(p("key"), "%s needs no key", f.Title)
	case key != "" && !sourceKeyRE.MatchString(key):
		v.add(p("key"), "A key has only letters, digits, dots, dashes and underscores")
	}
}
