// Package model has helpers for the configuration: defaults, validation,
// comparison and handling of secrets.
package model

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/schema"
)

// Config is the whole configuration of a firewall.
type Config = api.Config

// Firewall is the destination of policies for traffic to the firewall itself.
const Firewall = "firewall"

// SecretMask stands in for a stored secret in everything the API returns.
const SecretMask = "********"

// Str, List and Bool read optional values.
func Str(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func List[T any](l *[]T) []T {
	if l == nil {
		return nil
	}
	return *l
}

func Bool(b *bool) bool { return b != nil && *b }

func Int(i *int) int {
	if i == nil {
		return 0
	}
	return *i
}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }

// Clone returns a deep copy.
func Clone(c Config) Config {
	b, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	var out Config
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	Normalize(&out)
	return out
}

func filled[T any](s *[]T) {
	if *s == nil {
		*s = []T{}
	}
}

// Normalize replaces missing lists by empty ones, so clients never see null.
func Normalize(c *Config) {
	filled(&c.Addresses)
	filled(&c.DestinationNat)
	filled(&c.Devices)
	filled(&c.Dhcp)
	filled(&c.Groups)
	filled(&c.Interfaces)
	filled(&c.Policies)
	filled(&c.Routes)
	filled(&c.Services)
	filled(&c.SourceNat)
	filled(&c.Users)
	filled(&c.Zones)
	filled(&c.Dns.Forwarders)
	filled(&c.Ntp.Servers)
	for i := range c.Zones {
		filled(&c.Zones[i].Interfaces)
	}
	lists := [][]api.Policy{c.Policies}
	for _, s := range List(c.RuleSets) {
		lists = append(lists, s.Policies)
	}
	for _, l := range lists {
		for i := range l {
			// The earlier way to write it.
			if p := &l[i]; Bool(p.Decrypt) && Tls(*p) == api.PolicyTlsOpen {
				p.Tls, p.Decrypt = Ptr(api.PolicyTlsOpen), nil
			}
		}
	}
	for i := range c.Interfaces {
		// The provider gives these their address, so there is nothing to choose.
		if x := &c.Interfaces[i]; (DialsUp(x.Type) || ByCarrier(x.Type)) && !slices.ContainsFunc(List(x.Addresses), func(a string) bool { return !strings.Contains(a, ":") }) {
			x.Mode = api.InterfaceModeNone
		}
	}
	for _, s := range SharedConfigs(*c) {
		if s.Config != nil {
			Normalize(s.Config)
		}
	}
}

// MaskSecrets hides stored secrets.
func MaskSecrets(c Config) Config {
	return withSecrets(c, func([]string, string) string { return SecretMask })
}

// RestoreSecrets puts the secrets of old back where c only has the mask. A
// mask without a stored secret becomes empty.
func RestoreSecrets(c *Config, old Config) {
	stored := map[string]string{}
	withSecrets(old, func(path []string, v string) string {
		stored[strings.Join(path, "\x00")] = v
		return v
	})
	*c = withSecrets(*c, func(path []string, v string) string {
		if v == SecretMask {
			return stored[strings.Join(path, "\x00")]
		}
		return v
	})
}

// withSecrets returns a copy of c with every secret changed by f.
func withSecrets(c Config, f func(path []string, v string) string) Config {
	m := toMap(c)
	_ = schema.Secrets(m, func(path []string, v string) (string, error) { return f(path, v), nil })
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	var out Config
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

// Diff lists what changed from a to b.
func Diff(a, b Config) []api.Change {
	out := []api.Change{}
	diffObject(schema.Root, nil, toMap(a), toMap(b), &out)
	return out
}

func toMap(c Config) map[string]any {
	b, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		panic(err)
	}
	return m
}

func join(path []string, more ...string) []string { return append(slices.Clone(path), more...) }

func diffObject(n *schema.Node, path []string, a, b map[string]any, out *[]api.Change) {
	for _, c := range n.Children {
		if n.Kind == schema.Collection && c.JSON == n.Key {
			continue
		}
		diffValue(c, join(path, c.JSON), a[c.JSON], b[c.JSON], out)
	}
}

func diffValue(n *schema.Node, path []string, a, b any, out *[]api.Change) {
	switch n.Kind {
	case schema.Object:
		am, _ := a.(map[string]any)
		bm, _ := b.(map[string]any)
		diffObject(n, path, am, bm, out)
	case schema.Collection:
		diffCollection(n, path, entries(n, a), entries(n, b), out)
	default:
		before, after := show(n, a), show(n, b)
		if before == after {
			if n.Secret && a != b {
				*out = append(*out, api.Change{Kind: api.ChangeKindChanged, Path: path, Before: &before, After: &after})
			}
			return
		}
		ch := api.Change{Kind: api.ChangeKindChanged, Path: path, Before: &before, After: &after}
		if before == "" {
			ch.Kind, ch.Before = api.ChangeKindAdded, nil
		} else if after == "" {
			ch.Kind, ch.After = api.ChangeKindRemoved, nil
		}
		*out = append(*out, ch)
	}
}

type entry struct {
	key   string
	value map[string]any
}

func entries(n *schema.Node, v any) []entry {
	list, _ := v.([]any)
	var out []entry
	for _, e := range list {
		m, _ := e.(map[string]any)
		key, _ := m[n.Key].(string)
		out = append(out, entry{key, m})
	}
	return out
}

func find(es []entry, key string) (map[string]any, bool) {
	for _, e := range es {
		if e.key == key {
			return e.value, true
		}
	}
	return nil, false
}

func diffCollection(n *schema.Node, path []string, a, b []entry, out *[]api.Change) {
	var orderA, orderB []string
	for _, e := range a {
		if _, ok := find(b, e.key); ok {
			orderA = append(orderA, e.key)
		} else {
			*out = append(*out, api.Change{Kind: api.ChangeKindRemoved, Path: join(path, e.key)})
		}
	}
	for _, e := range b {
		p := join(path, e.key)
		old, ok := find(a, e.key)
		if !ok {
			*out = append(*out, api.Change{Kind: api.ChangeKindAdded, Path: p})
		} else {
			orderB = append(orderB, e.key)
		}
		diffObject(n, p, old, e.value, out)
	}
	if n.Ordered && !slices.Equal(orderA, orderB) {
		before, after := joinWords(orderA), joinWords(orderB)
		*out = append(*out, api.Change{Kind: api.ChangeKindMoved, Path: path, Before: &before, After: &after})
	}
}
