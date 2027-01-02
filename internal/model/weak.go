package model

import (
	"crypto/rsa"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// weak.json is the one list of settings that choose weak encryption or none. The
// security check and the command line read it here, and the forms of the web
// interface in web/src/weak.ts. Such a setting is allowed, because the other side
// can be old. A default is never weak, except where there is a note.
//
//go:embed weak.json
var weakList []byte

// WeakRule says which values of a setting are weak.
type WeakRule struct {
	// Setting has property names, such as backups.type.
	Setting string `json:"setting"`
	// Values are matched by weakValue.
	Values []string `json:"values"`
	// When has other settings of the same entry, and what they must be.
	When map[string][]string `json:"when"`
	// Proxied is for a pool of servers, and limits the rule to those for which the
	// firewall itself reads the traffic.
	Proxied bool `json:"proxied"`
	// What the entry is, such as Backup destination.
	What       string         `json:"what"`
	Importance api.Importance `json:"importance"`
	Says       string         `json:"says"`
	Better     string         `json:"better"`
	// Note is for what is usual and fine for now. Forms and the command line then
	// say so without a warning sign, and the importance is low.
	Note bool `json:"note"`
	// Check is the security check that reports it, if it is not weak-encryption.
	Check string `json:"check"`
}

// WeakRules is the whole list. Of several that match a setting, the first counts.
var WeakRules = func() []WeakRule {
	var out []WeakRule
	if err := json.Unmarshal(weakList, &out); err != nil {
		panic(err)
	}
	return out
}()

// Weakness is a setting of a configuration that matches a rule.
type Weakness struct {
	WeakRule
	// Entry is the name of the entry, or empty for a part that there is once.
	Entry string
	Path  []string
}

// ID tells weaknesses apart. It is a part of the name of a finding.
func (w Weakness) ID() string {
	if w.Entry == "" {
		return w.Setting
	}
	return w.Setting + "." + w.Entry
}

// Title is one line that says what is wrong and where.
func (w Weakness) Title() string {
	says := strings.TrimSuffix(w.Says, ".")
	if w.Entry == "" {
		return w.What + ": " + says
	}
	return w.What + " " + w.Entry + ": " + says
}

// WeakEncryption lists what is weak in c, without what is turned off.
func WeakEncryption(c Config) []Weakness {
	b, err := json.Marshal(c)
	if err != nil {
		return nil
	}
	var t map[string]any
	if json.Unmarshal(b, &t) != nil {
		return nil
	}
	return WeakIn(t)
}

// WeakIn is WeakEncryption for a configuration as generic JSON.
func WeakIn(t map[string]any) []Weakness {
	var out []Weakness
	known := map[string]bool{}
	for _, r := range WeakRules {
		words := strings.Split(r.Setting, ".")
		var walk func(n *schema.Node, at map[string]any, left, path []string, entry string, owner map[string]any)
		walk = func(n *schema.Node, at map[string]any, left, path []string, entry string, owner map[string]any) {
			if at["disabled"] == true || n.ByJSON("enabled") != nil && at["enabled"] != true {
				return
			}
			x := n.ByJSON(left[0])
			here := append(slices.Clone(path), left[0])
			if len(left) == 1 {
				w := Weakness{WeakRule: r, Entry: entry, Path: here}
				if !known[w.ID()] && weakAny(t, at[left[0]], r.Values) && r.applies(t, owner) {
					known[w.ID()] = true
					out = append(out, w)
				}
				return
			}
			switch v := at[left[0]].(type) {
			case map[string]any:
				if len(path) == 0 {
					owner = v
				}
				walk(x, v, left[1:], here, entry, owner)
			case []any:
				for _, e := range v {
					if m, ok := e.(map[string]any); ok {
						name := fmt.Sprint(m[x.Key])
						walk(x, m, left[1:], append(slices.Clone(here), name), name, m)
					}
				}
			}
		}
		walk(schema.Root, t, words, nil, "", t)
	}
	return out
}

// applies checks the other settings of the entry that the rule names.
func (r WeakRule) applies(t, entry map[string]any) bool {
	for key, values := range r.When {
		if !weakAny(t, inEntry(entry, strings.Split(key, ".")), values) {
			return false
		}
	}
	return !r.Proxied || proxied(t, entry["name"])
}

// inEntry finds a setting. In a list, it is those of all entries that are on.
func inEntry(v any, keys []string) any {
	if len(keys) == 0 {
		return v
	}
	switch v := v.(type) {
	case map[string]any:
		return inEntry(v[keys[0]], keys[1:])
	case []any:
		out := []any{}
		for _, e := range entriesOn(v) {
			out = append(out, inEntry(e, keys))
		}
		return out
	}
	return nil
}

// entriesOn lists the entries of a list that are not turned off.
func entriesOn(list any) []map[string]any {
	l, _ := list.([]any)
	var out []map[string]any
	for _, e := range l {
		if m, ok := e.(map[string]any); ok && m["disabled"] != true {
			out = append(out, m)
		}
	}
	return out
}

// proxied reports whether the firewall reads the traffic for a pool of servers, so
// that it also decides about the encryption to them. It forwards the rest as it is.
func proxied(t map[string]any, pool any) bool {
	policies := entriesOn(t["policies"])
	for _, s := range entriesOn(t["ruleSets"]) {
		policies = append(policies, entriesOn(s["policies"])...)
	}
	for _, p := range policies {
		to, _ := p["sendTo"].(map[string]any)
		if to["pool"] != pool {
			continue
		}
		switch to["mode"] {
		case "https", "http", "tls":
			return true
		case nil, "":
			if to["certificate"] != nil && to["certificate"] != "" {
				return true
			}
		}
	}
	for _, r := range entriesOn(t["reverseProxies"]) {
		if r["mode"] != "tls-passthrough" && (r["pool"] == pool || slices.ContainsFunc(entriesOn(r["routes"]), func(x map[string]any) bool { return x["pool"] == pool })) {
			return true
		}
	}
	return false
}

func weakAny(t map[string]any, v any, values []string) bool {
	if l, ok := v.([]any); ok {
		return slices.ContainsFunc(l, func(e any) bool { return weakAny(t, e, values) })
	}
	s := ""
	if v != nil {
		s = fmt.Sprint(v)
	}
	return slices.ContainsFunc(values, func(want string) bool { return weakValue(t, s, want) })
}

// weakValue compares a value with one of a rule. * is any value and an empty one
// is none. http is an address without encryption, http-public one on the internet,
// and public a host there.
func weakValue(t map[string]any, s, want string) bool {
	switch want {
	case "*":
		return s != ""
	case "http":
		return strings.HasPrefix(strings.ToLower(s), "http://")
	case "http-public":
		u, err := url.Parse(s)
		return err == nil && strings.EqualFold(u.Scheme, "http") && public(t, u.Hostname())
	case "public":
		return public(t, s)
	}
	return s == want
}

// public reports whether a host is on the internet, as far as its name or address
// tells. A name without a dot is one of a local network. The name of an address
// object stands for its first address.
func public(t map[string]any, host string) bool {
	l, _ := t["addresses"].([]any)
	for _, e := range l {
		if m, _ := e.(map[string]any); m != nil && m["name"] == host {
			if values, _ := m["values"].([]any); len(values) > 0 {
				host = fmt.Sprint(values[0])
			}
			break
		}
	}
	if p, err := netip.ParseAddrPort(host); err == nil {
		return FromOutside(p.Addr())
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return FromOutside(a)
	}
	if name, _, ok := strings.Cut(host, ":"); ok {
		host = name
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(host, ".") {
		return false
	}
	return !slices.ContainsFunc([]string{".local", ".lan", ".internal", ".home.arpa", ".localdomain"}, func(end string) bool { return strings.HasSuffix(host, end) })
}

// WeakCertificate says what is weak in the first certificate of PEM text, or nothing.
func WeakCertificate(chain string) string {
	for _, b := range blocks(chain) {
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			continue
		}
		if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
			return fmt.Sprintf("its RSA key has only %d bits", k.N.BitLen())
		}
		switch c.SignatureAlgorithm {
		case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			return "it is signed with " + c.SignatureAlgorithm.String()
		}
		return ""
	}
	return ""
}
