package model

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// objectFields are the parts of the schema with a property that takes the name
// of an address object in place of an address, and what is above them.
var objectFields = func() map[*schema.Node]bool {
	out := map[*schema.Node]bool{}
	var find func(n *schema.Node) bool
	find = func(n *schema.Node) bool {
		has := n.Object != ""
		for _, c := range n.Children {
			// Shared configurations are for other firewalls, with their own objects.
			if n != schema.Root || c.JSON != "central" {
				has = find(c) || has
			}
		}
		if has {
			out[n] = true
		}
		return has
	}
	find(schema.Root)
	return out
}()

// eachObjectField calls f for every property of c that takes the name of an
// address object. f gets the values, and sets others when it returns true.
func eachObjectField(c *Config, f func(path []string, n *schema.Node, values []string) ([]string, bool)) {
	var walk func(n *schema.Node, v reflect.Value, path []string)
	walk = func(n *schema.Node, v reflect.Value, path []string) {
		for v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return
			}
			v = v.Elem()
		}
		switch {
		case n.Object != "" && v.Kind() == reflect.String:
			if l, ok := f(path, n, []string{v.String()}); ok {
				v.SetString(l[0])
			}
		case n.Object != "":
			if l, ok := f(path, n, v.Interface().([]string)); ok {
				v.Set(reflect.ValueOf(l))
			}
		case v.Kind() == reflect.Slice:
			for i := range v.Len() {
				p := path
				if k := property(v.Index(i), n.Key); k.IsValid() && k.Kind() == reflect.String {
					p = join(path, k.String())
				}
				below(n, v.Index(i), p, walk)
			}
		default:
			below(n, v, path, walk)
		}
	}
	walk(schema.Root, reflect.ValueOf(c), nil)
}

func below(n *schema.Node, v reflect.Value, path []string, walk func(*schema.Node, reflect.Value, []string)) {
	for _, c := range n.Children {
		if objectFields[c] {
			if x := property(v, c.JSON); x.IsValid() {
				walk(c, x, join(path, c.JSON))
			}
		}
	}
}

// property finds the field of a generated type by its name in the API.
func property(v reflect.Value, name string) reflect.Value {
	t := v.Type()
	for i := range t.NumField() {
		if tag, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); tag == name && name != "" {
			return v.Field(i)
		}
	}
	return reflect.Value{}
}

// fixed returns the addresses of an object that only a commit can change.
func fixed(objects map[string]api.Address, name string, seen ...string) ([]ipset.Range, error) {
	a, ok := objects[name]
	if !ok {
		return nil, fmt.Errorf("There is no address object named %q", name)
	}
	if slices.Contains(seen, name) {
		return nil, fmt.Errorf("%s contains itself", name)
	}
	var out []ipset.Range
	switch a.Type {
	case api.AddressTypeStatic:
		for _, s := range List(a.Values) {
			r, err := ipset.Parse(s)
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
	case api.AddressTypeGroup:
		for _, m := range List(a.Members) {
			r, err := fixed(objects, m, append(slices.Clone(seen), name)...)
			if err != nil {
				return nil, err
			}
			out = append(out, r...)
		}
	default:
		return nil, fmt.Errorf("The addresses of %s can change by themselves. This needs an object with fixed ones, so of type static or group", name)
	}
	return ipset.Merge(out), nil
}

// most is how many addresses a list of single addresses takes from an object.
const most = 64

// stands returns what the object name stands for in a property like n.
func stands(objects map[string]api.Address, n *schema.Node, name string) ([]string, error) {
	rs, err := fixed(objects, name)
	if err != nil {
		return nil, err
	}
	limit := most
	if n.Kind != schema.List {
		limit = 1
	}
	var out []string
	for _, r := range rs {
		if n.Object == "network" {
			for _, p := range r.Prefixes() {
				out = append(out, p.String())
			}
			continue
		}
		for a := r.From; ; a = a.Next() {
			if out = append(out, a.String()); a == r.To || len(out) > limit {
				break
			}
		}
	}
	switch {
	case len(out) == 0:
		return nil, fmt.Errorf("%s has no addresses", name)
	case n.Object != "network" && limit > 1 && len(out) > limit:
		return nil, fmt.Errorf("%s has more than %d addresses. This needs single ones", name, most)
	case limit == 1 && len(out) > 1:
		return nil, fmt.Errorf("%s has more than one %s. Only one fits here", name, map[bool]string{true: "network", false: "address"}[n.Object == "network"])
	}
	return out, nil
}

// objectsOf returns the address objects of c by name, with those of the plan and
// those that every firewall knows.
func objectsOf(c Config) map[string]api.Address {
	out := map[string]api.Address{}
	for _, a := range withKnown(planObjects(c)) {
		out[a.Name] = a
	}
	return out
}

// withAddresses returns c with addresses in place of the names of objects, where a
// feature needs addresses. What does not fit stays, and unsuited reports it.
func withAddresses(c Config) Config {
	objects := objectsOf(c)
	if len(objects) == 0 {
		return c
	}
	used := false
	eachObjectField(&c, func(_ []string, _ *schema.Node, values []string) ([]string, bool) {
		used = used || slices.ContainsFunc(values, func(s string) bool { _, ok := objects[s]; return ok })
		return nil, false
	})
	if !used {
		return c
	}
	// The slices of c belong to others.
	b, err := json.Marshal(c)
	if err != nil {
		return c
	}
	var out Config
	if json.Unmarshal(b, &out) != nil {
		return c
	}
	eachObjectField(&out, func(_ []string, n *schema.Node, values []string) ([]string, bool) {
		var l []string
		changed := false
		for _, s := range values {
			x := []string{s}
			if _, ok := objects[s]; ok {
				if a, err := stands(objects, n, s); err == nil {
					x, changed = a, true
				}
			}
			l = append(l, x...)
		}
		// Two objects can have the same address, which is no mistake.
		var once []string
		for _, s := range l {
			if !slices.Contains(once, s) {
				once = append(once, s)
			}
		}
		return once, changed
	})
	return out
}

// unsuited explains which objects of c, as it was entered, cannot be used where
// they are named. That says more than what the feature finds wrong.
func (v *checker) unsuited(c Config) {
	objects := objectsOf(c)
	if len(objects) == 0 {
		return
	}
	eachObjectField(&c, func(path []string, n *schema.Node, values []string) ([]string, bool) {
		for _, s := range values {
			// A host name can be the same as the name of an object.
			if _, ok := objects[s]; !ok || n.Object == "host" {
				continue
			}
			if _, err := stands(objects, n, s); err != nil {
				v.problems = slices.DeleteFunc(v.problems, func(p api.Problem) bool { return slices.Equal(p.Path, path) })
				v.add(path, "%v", err)
			}
		}
		return nil, false
	})
}

// SameNetworks reports whether networks is what the entered list stands for in c.
func SameNetworks(c Config, entered, networks []string) bool {
	objects := objectsOf(c)
	list := &schema.Node{Kind: schema.List, Object: "network"}
	set := func(l []string) []string {
		var out []string
		for _, s := range l {
			if x, err := stands(objects, list, s); err == nil {
				out = append(out, x...)
			} else if p, ok := ParseNetwork(s); ok {
				out = append(out, p.String())
			} else {
				out = append(out, s)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(set(entered), set(networks))
}
