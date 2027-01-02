package dnsfilter

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The configuration has the zones of Nexora, and what belongs to them, as one
// list. The name says what an item is, and the settings are those of Nexora's
// document as JSON, so nothing that its screens can set is lost here.

type object = map[string]any

// usualAnchors are the keys of the root zone that Nexora comes with.
var usualAnchors = []object{
	{"zone": ".", "ds": "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{"zone": ".", "ds": "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

func usualOdoh() object {
	return object{"target_enabled": false, "proxy_enabled": false, "proxy_targets": []any{}, "proxy_timeout_ms": 2000, "key_rotation_hours": 24}
}

func field(o object, k string) string {
	s, _ := o[k].(string)
	return s
}

// shortName is a domain without the dot at its end, except for the root.
func shortName(s string) string {
	if s == "." {
		return s
	}
	return strings.TrimSuffix(s, ".")
}

func fullName(s string) string {
	return shortName(s) + strings.Repeat(".", min(1, len(strings.TrimPrefix(s, "."))))
}

// host puts items into their sections of d.
func host(d *document, items []api.DnsHosted) {
	sections := map[string]*[]object{}
	for _, k := range []string{"key", "trust-anchor", "no-validation", "rpz", "catalog", "zone"} {
		sections[k] = &[]object{}
	}
	d.Odoh = usualOdoh()
	views := map[string][]any{}
	for _, h := range items {
		o := object{}
		_ = json.Unmarshal([]byte(model.Str(h.Settings)), &o) // the configuration was checked
		parts := strings.Split(h.Name, "/")
		if h.Records != nil {
			o["records"] = *h.Records
		}
		switch kind := parts[0]; kind {
		case "odoh":
			for k, v := range o {
				d.Odoh[k] = v
			}
			continue
		case "view":
			o["name"] = parts[2]
			views[domain(parts[1])] = append(views[domain(parts[1])], o)
			continue
		case "trust-anchor":
			o["zone"] = fullName(parts[1])
		case "no-validation":
			// Nexora refuses one whose time is over.
			if end, err := time.Parse(time.RFC3339, field(o, "expires_at")); err == nil && end.Before(time.Now()) {
				continue
			}
			o["domain"] = fullName(parts[1])
		default:
			o["name"] = fullName(parts[1])
			if h.File != nil && kind == "rpz" {
				o["content"] = *h.File
			}
			if h.Secret != nil && kind == "rpz" {
				o["tsig_secret"] = *h.Secret
			}
			if h.Secret != nil && kind == "key" {
				o["secret"] = *h.Secret
			}
		}
		*sections[parts[0]] = append(*sections[parts[0]], o)
	}
	for _, z := range *sections["zone"] {
		if v := views[domain(field(z, "name"))]; v != nil {
			z["views"] = v
		}
	}
	if len(*sections["trust-anchor"]) == 0 {
		*sections["trust-anchor"] = usualAnchors
	}
	d.Keys, d.Anchors, d.Negative = sections["key"], sections["trust-anchor"], sections["no-validation"]
	d.Rpz, d.Catalogs, d.Zones = sections["rpz"], sections["catalog"], sections["zone"]
}

// item is what the configuration says about o.
func item(name string, o object) api.DnsHosted {
	h := api.DnsHosted{Name: name}
	rest := object{}
	for k, v := range o {
		switch s, _ := v.(string); k {
		case "name", "zone", "domain", "views":
		case "records":
			l := []string{}
			b, _ := json.Marshal(v)
			_ = json.Unmarshal(b, &l)
			h.Records = &l
		case "content":
			h.File = &s
		case "secret", "tsig_secret":
			h.Secret = &s
		default:
			rest[k] = v
		}
	}
	if len(rest) > 0 {
		b, _ := json.Marshal(rest)
		h.Settings = model.Ptr(string(b))
	}
	return h
}

func sameHosted(a, b api.DnsHosted) bool {
	var x, y document
	host(&x, []api.DnsHosted{a})
	host(&y, []api.DnsHosted{b})
	var m, n any
	_ = json.Unmarshal([]byte(model.Str(a.Settings)), &m)
	_ = json.Unmarshal([]byte(model.Str(b.Settings)), &n)
	return strings.EqualFold(a.Name, b.Name) && same(x, y) && same(m, n) && same(a.Records, b.Records)
}

func sameAnchors(l []object) bool {
	key := func(o object) string {
		return field(o, "zone") + strings.ToUpper(strings.Join(strings.Fields(field(o, "ds")), " "))
	}
	return len(l) == len(usualAnchors) && !slices.ContainsFunc(l, func(o object) bool {
		return !slices.ContainsFunc(usualAnchors, func(u object) bool { return key(u) == key(o) })
	})
}

// adoptHosted is the list for what Nexora has now.
func adoptHosted(old *[]api.DnsHosted, d document) *[]api.DnsHosted {
	if d.Zones == nil {
		return old // an older Nexora, which says nothing about them
	}
	was := map[string]api.DnsHosted{}
	for _, h := range model.Items(old) {
		was[strings.ToLower(h.Name)] = h
	}
	var out []api.DnsHosted
	add := func(name string, o object) {
		h := item(name, o)
		before, known := was[strings.ToLower(name)]
		// A view that waits until it can be served is still wanted.
		if known && strings.HasPrefix(name, "view/") && active(before) && !active(h) {
			o["active"] = true
			h = item(name, o)
		}
		if known && sameHosted(before, h) {
			h = before
		}
		out = append(out, h)
	}
	for _, o := range model.Items(d.Keys) {
		add("key/"+shortName(field(o, "name")), o)
	}
	if anchors := model.Items(d.Anchors); !sameAnchors(anchors) {
		for _, o := range anchors {
			name := "trust-anchor/" + shortName(field(o, "zone")) + "/"
			// The number of the key, and the start of its hash.
			if f := strings.Fields(field(o, "ds")); len(f) > 3 {
				name += f[0] + "-" + strings.ToLower(f[3][:min(8, len(f[3]))])
			}
			for _, h := range model.Items(old) {
				if p := strings.Split(h.Name, "/"); p[0] == "trust-anchor" && sameHosted(h, item(h.Name, o)) && domain(p[1]) == domain(field(o, "zone")) {
					name = h.Name
				}
			}
			add(name, o)
		}
	}
	for _, o := range model.Items(d.Negative) {
		add("no-validation/"+shortName(field(o, "domain")), o)
	}
	for _, o := range model.Items(d.Rpz) {
		add("rpz/"+shortName(field(o, "name")), o)
	}
	for _, o := range model.Items(d.Catalogs) {
		add("catalog/"+shortName(field(o, "name")), o)
	}
	for _, o := range model.Items(d.Zones) {
		name := shortName(field(o, "name"))
		add("zone/"+name, o)
		views, _ := o["views"].([]any)
		for _, v := range views {
			if v, ok := v.(object); ok {
				add("view/"+name+"/"+field(v, "name"), v)
			}
		}
	}
	if usual := usualOdoh(); d.Odoh != nil && !same(d.Odoh, usual) {
		o := object{}
		for k, v := range d.Odoh {
			if !same(v, usual[k]) {
				o[k] = v
			}
		}
		add("odoh", o)
	}
	if len(out) == 0 {
		return nil
	}
	return &out
}

func active(h api.DnsHosted) bool {
	var o struct {
		Active bool `json:"active"`
	}
	_ = json.Unmarshal([]byte(model.Str(h.Settings)), &o)
	return o.Active
}

// wantsViews says whether f has views that should be served.
func wantsViews(f api.DnsFilter) bool {
	return slices.ContainsFunc(model.Items(f.Hosted), func(h api.DnsHosted) bool { return strings.HasPrefix(h.Name, "view/") && active(h) })
}

// staged says whether d does not serve a view that f wants to be served.
func staged(f api.DnsFilter, d document) bool {
	for _, z := range model.Items(d.Zones) {
		views, _ := z["views"].([]any)
		for _, v := range views {
			v, _ := v.(object)
			name := "view/" + shortName(field(z, "name")) + "/" + field(v, "name")
			if on, _ := v["active"].(bool); !on && slices.ContainsFunc(model.Items(f.Hosted), func(h api.DnsHosted) bool { return strings.EqualFold(h.Name, name) && active(h) }) {
				return true
			}
		}
	}
	return false
}
