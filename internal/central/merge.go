// Package central lets one firewall manage others.
//
// Every firewall that joined keeps a connection open to the server, so it can
// be behind any router. The server uses that connection to send it a signed
// bundle of shared configurations, and to pass on requests of administrators
// to the API of the firewall. The firewall mixes the bundle into its own
// configuration and commits the result. Nothing it does afterwards needs the
// server.
package central

import (
	"cmp"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// shareable describes what a bundle can have: the parts of a shared
// configuration, and the address plan, which comes from the server's own.
var shareable = withPlan(*schema.Root.At("central.shared.config"))

func withPlan(n schema.Node) *schema.Node {
	n.Children = append(slices.Clone(n.Children), schema.Root.ByJSON("subnets"), schema.Root.ByJSON("allocations"))
	return &n
}

// Placed is a part of the configuration that came from the server. It has what
// is needed to take it out again.
type Placed struct {
	Path     []string `json:"path"`
	Value    any      `json:"value"`
	Enforced bool     `json:"enforced"` // the server wins
	// What the firewall had there itself, and where in the list it was.
	Old   any    `json:"old,omitempty"`
	Index int    `json:"index,omitempty"`
	After string `json:"after,omitempty"`
}

// unset values say nothing, so what the firewall has stays. The server can say
// that something is off, so false is a value.
func unset(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case conf.Tree:
		return len(v) == 0
	}
	return false
}

func index(n *schema.Node, list []any, key string) int {
	return slices.IndexFunc(list, func(e any) bool {
		m, _ := e.(conf.Tree)
		return m[n.Key] == key
	})
}

func keyAt(n *schema.Node, list []any, i int) string {
	if i < 0 || i >= len(list) {
		return ""
	}
	m, _ := list[i].(conf.Tree)
	k, _ := m[n.Key].(string)
	return k
}

// mix puts what shared says into local. Entries of lists are taken as a whole.
// If enforce is set, shared wins and its ordered entries come first. Otherwise
// it only fills gaps and its ordered entries come last.
func mix(n *schema.Node, local, shared conf.Tree, enforce bool, path []string, placed *[]Placed) {
	for _, c := range n.Children {
		v := shared[c.JSON]
		if unset(v) {
			continue
		}
		here := append(slices.Clone(path), c.JSON)
		switch c.Kind {
		case schema.Object:
			m, ok := local[c.JSON].(conf.Tree)
			if !ok {
				m = conf.Tree{}
			}
			sub, _ := v.(conf.Tree)
			if mix(c, m, sub, enforce, here, placed); len(m) > 0 {
				local[c.JSON] = m
			}
		case schema.Collection:
			mixList(c, local, v.([]any), enforce, here, placed)
		default:
			old := local[c.JSON]
			if unset(old) || old == false {
				old = nil
			} else if !enforce {
				continue
			}
			local[c.JSON] = v
			*placed = append(*placed, Placed{Path: here, Value: v, Enforced: enforce, Old: old})
		}
	}
}

func mixList(n *schema.Node, local conf.Tree, shared []any, enforce bool, path []string, placed *[]Placed) {
	before, _ := local[n.JSON].([]any)
	list := slices.Clone(before)
	var block []any
	for _, e := range shared {
		key := keyAt(n, []any{e}, 0)
		p := Placed{Path: append(slices.Clone(path), key), Value: e, Enforced: enforce}
		if i := index(n, before, key); i >= 0 {
			if !enforce {
				continue
			}
			p.Old, p.Index, p.After = before[i], i, keyAt(n, before, i-1)
			i = index(n, list, key)
			if !n.Ordered {
				list[i] = e
				*placed = append(*placed, p)
				continue
			}
			list = slices.Delete(list, i, i+1)
		}
		block = append(block, e)
		*placed = append(*placed, p)
	}
	first, second := list, block
	if enforce && n.Ordered {
		first, second = block, list
	}
	// Policies at the top that leave the decision to others stay above those that
	// decide, also above those of the other side. Otherwise they would no longer
	// count for the traffic that a policy of the other side allows.
	a, b := 0, 0
	if len(path) == 1 && path[0] == "policies" {
		a, b = goingOn(first), goingOn(second)
	}
	local[n.JSON] = slices.Concat(first[:a], second[:b], first[a:], second[b:])
}

// goingOn counts the policies at the top that leave the decision to others.
func goingOn(list []any) int {
	n := slices.IndexFunc(list, func(e any) bool {
		m, _ := e.(conf.Tree)
		return m["action"] != string(api.PolicyActionContinue)
	})
	if n < 0 {
		return len(list)
	}
	return n
}

// tidy removes what says nothing on a firewall itself: settings that are off, and
// parts without any setting.
func tidy(n *schema.Node, t conf.Tree) {
	for _, c := range n.Children {
		switch v := t[c.JSON].(type) {
		case conf.Tree:
			if tidy(c, v); len(v) == 0 {
				delete(t, c.JSON)
			}
		case bool:
			if !v && !c.Required {
				delete(t, c.JSON)
			}
		}
	}
}

// take removes what was placed and puts back what the firewall had itself.
// Defaults that somebody changed since belong to the firewall and stay.
func take(t conf.Tree, placed []Placed) {
	type back struct {
		Placed
		node *schema.Node
		at   conf.Tree
	}
	var backs []back
	for _, p := range placed {
		n, at := follow(t, p.Path)
		if n == nil {
			continue
		}
		if n.Kind != schema.Collection {
			if p.Enforced || reflect.DeepEqual(at[n.JSON], p.Value) {
				if at[n.JSON] = p.Old; p.Old == nil {
					delete(at, n.JSON)
				}
			}
			continue
		}
		list, _ := at[n.JSON].([]any)
		i := index(n, list, p.Path[len(p.Path)-1])
		if i >= 0 && !p.Enforced && !alike(n, list[i], p.Value) {
			continue
		}
		if i >= 0 {
			at[n.JSON] = slices.Delete(slices.Clone(list), i, i+1)
		}
		if p.Old != nil {
			backs = append(backs, back{p, n, at})
		}
	}
	// In the order they had, so that each finds the one before it.
	slices.SortStableFunc(backs, func(a, b back) int { return cmp.Compare(a.Index, b.Index) })
	for _, b := range backs {
		list, _ := b.at[b.node.JSON].([]any)
		i := index(b.node, list, b.After) + 1
		if i == 0 && b.After != "" {
			i = min(b.Index, len(list))
		}
		b.at[b.node.JSON] = slices.Insert(slices.Clone(list), i, b.Old)
	}
}

// alike reports whether two entries of n say the same. Records from before entries
// had a uuid do not have it.
func alike(n *schema.Node, a, b any) bool {
	plain := func(v any) any {
		b, err := json.Marshal(v)
		if err != nil {
			return v
		}
		var out conf.Tree
		if json.Unmarshal(b, &out) != nil || out == nil {
			return v
		}
		delete(out, schema.ID)
		schema.TakeIDs(n, out)
		return out
	}
	return reflect.DeepEqual(plain(a), plain(b))
}

// follow finds the part that path names, and what holds it. A path to an entry
// leads to its list.
func follow(t conf.Tree, path []string) (*schema.Node, conf.Tree) {
	n, at := schema.Root, t
	for _, p := range path {
		if n = n.ByJSON(p); n == nil || n.Kind != schema.Object {
			return n, at
		}
		m, ok := at[p].(conf.Tree)
		if !ok {
			m = conf.Tree{}
			at[p] = m
		}
		at = m
	}
	return nil, nil
}

// unknown finds a part of t that this software does not know, which happens
// when the server is newer. Ignoring it could leave a policy incomplete.
func unknown(n *schema.Node, t conf.Tree) string {
	for k, v := range t {
		c := n.ByJSON(k)
		if c == nil {
			return k
		}
		found := ""
		switch v := v.(type) {
		case conf.Tree:
			found = unknown(c, v)
		case []any:
			for _, e := range v {
				if m, ok := e.(conf.Tree); ok && found == "" {
					found = unknown(c, m)
				}
			}
		}
		if found != "" {
			return k + " " + found
		}
	}
	return ""
}

// only returns the parts of t that can be shared and say something.
func only(t conf.Tree) conf.Tree {
	out := conf.Tree{}
	for _, c := range shareable.Children {
		if v := t[c.JSON]; !unset(v) {
			out[c.JSON] = v
		}
	}
	return out
}
