// Package model has helpers for the configuration: defaults, validation,
// comparison and handling of secrets.
package model

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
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

// Diff lists what changed from a to b. An entry with another name is listed as
// renamed, without the settings that name it, because they mean the same as before.
func Diff(a, b Config) []api.Change {
	out := []api.Change{}
	x, y := toMap(a), toMap(b)
	identify(schema.Root, x, nil, "", uuidFor)
	identify(schema.Root, y, x, "", uuidFor)
	rs := renames(x, y)
	rs.follow(x, x, true)
	for _, r := range rs {
		switch {
		case r.entry[r.key] == r.To: // it is called after an entry that was renamed
		case r.key == "name":
			out = append(out, api.Change{Kind: api.ChangeKindRenamed, Path: r.path, Before: &r.From, After: &r.To})
		default:
			out = append(out, api.Change{Kind: api.ChangeKindChanged, Path: join(r.path, r.key), Before: &r.From, After: &r.To})
		}
	}
	rs.name()
	diffObject(schema.Root, nil, x, y, &out)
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
		if n.Kind == schema.Collection && (c.JSON == n.Key || c.JSON == schema.ID) {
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
	id    string
	value map[string]any
}

func entries(n *schema.Node, v any) []entry {
	var out []entry
	list, _ := v.([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		out = append(out, entry{text(m, n.Key), text(m, schema.ID), m})
	}
	return out
}

// find returns the entry of es that is the same as e, one of the list others: the one
// with its uuid, or the one with its name if each of the two is new to the other list.
func find(es, others []entry, e entry) (map[string]any, bool) {
	known := func(l []entry, id string) bool {
		return slices.ContainsFunc(l, func(x entry) bool { return x.id == id })
	}
	for _, x := range es {
		if x.id == e.id || x.key == e.key && !known(others, x.id) && !known(es, e.id) {
			return x.value, true
		}
	}
	return nil, false
}

func diffCollection(n *schema.Node, path []string, a, b []entry, out *[]api.Change) {
	var orderA, orderB []string
	for _, e := range a {
		if _, ok := find(b, a, e); ok {
			orderA = append(orderA, e.key)
		} else {
			*out = append(*out, api.Change{Kind: api.ChangeKindRemoved, Path: join(path, e.key)})
		}
	}
	for _, e := range b {
		p := join(path, e.key)
		old, ok := find(a, b, e)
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
