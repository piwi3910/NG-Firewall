package model

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// scope finds the part of the generic configuration t that has its own names:
// all of it, or one of the configurations that a server shares.
func scope(t map[string]any, shared string) (*schema.Node, map[string]any, error) {
	if shared == "" {
		return schema.Root, t, nil
	}
	central, _ := t["central"].(map[string]any)
	list, _ := central["shared"].([]any)
	for _, x := range list {
		if m, _ := x.(map[string]any); m["name"] == shared {
			c, _ := m["config"].(map[string]any)
			return schema.Root.At("central.shared.config"), c, nil
		}
	}
	return nil, nil, fmt.Errorf("There is no shared configuration named %q", shared)
}

// listOf returns the entries of a collection, such as sdwan.sites.
func listOf(root *schema.Node, t map[string]any, collection string) (*schema.Node, []any) {
	n := root.At(collection)
	if n == nil || n.Kind != schema.Collection {
		return nil, nil
	}
	parts := strings.Split(collection, ".")
	for _, p := range parts[:len(parts)-1] {
		t, _ = t[p].(map[string]any)
	}
	l, _ := t[n.JSON].([]any)
	return n, l
}

func entryOf(n *schema.Node, l []any, name string) map[string]any {
	for _, x := range l {
		if m, _ := x.(map[string]any); m != nil && m[n.Key] == name {
			return m
		}
	}
	return nil
}

// use is a part of a configuration with names of its own, where an entry can be named.
type use struct {
	root    *schema.Node
	t       map[string]any
	path    []string
	objects map[string]api.Address
}

// usesOf returns where entries of collection, which is in t, can be named. Shared
// configurations use the address plan of the server that has them. It remembers the
// objects, so it still knows what a name means after the entry is gone.
func usesOf(root *schema.Node, t map[string]any, collection string) []use {
	out := []use{{root: root, t: t, objects: objectsOf(configOf(t))}}
	if root != schema.Root || collection != "subnets" && collection != "allocations" {
		return out
	}
	plan := configOf(t)
	for _, s := range objectsIn(partOf(t, "central", "shared")) {
		if c, _ := s["config"].(map[string]any); c != nil {
			own := configOf(c)
			own.Subnets, own.Allocations = plan.Subnets, plan.Allocations
			out = append(out, use{schema.Root.At(sharedList + ".config"), c, []string{"central", "shared", text(s, "name"), "config"}, objectsOf(own)})
		}
	}
	return out
}

// references calls f for every value in u that names the entry of collection.
// f returns what to put there. Others are the collections besides it where the
// value can come from.
func (u use) references(collection, name string, f func(path, others []string) string) {
	eachReference(u.root, u.t, func(path []string, n *schema.Node, v string) string {
		if v != name && (n.Name != logWord || !strings.EqualFold(v, name)) || n.Name == findings.Name || !slices.Contains(n.Refs, collection) {
			return v // an accepted finding is about the entry and does not need it
		}
		if n.Object == "host" {
			// A host name can be the same as the name of an object that does not fit.
			if _, err := stands(u.objects, n, name); err != nil {
				return v
			}
		}
		others := slices.DeleteFunc(slices.Clone(n.Refs), func(s string) bool { return s == collection })
		return f(join(u.path, path...), others)
	})
}

// References lists the settings of c that name an entry of collection, such as
// addresses or sdwan.sites. shared looks in that shared configuration instead.
func References(c Config, shared, collection, name string) ([]api.Reference, error) {
	root, t, err := scope(toMap(c), shared)
	if err != nil {
		return nil, err
	}
	if n, _ := listOf(root, t, collection); n == nil {
		return nil, fmt.Errorf("%q is not a list of named entries", collection)
	}
	out := []api.Reference{}
	for _, u := range usesOf(root, t, collection) {
		u.references(collection, name, func(path, _ []string) string {
			out = append(out, api.Reference{Path: path})
			return name
		})
	}
	return out, nil
}

// RenameEntry returns c with another name for an entry of collection, also in all
// settings that name it.
func RenameEntry(c Config, shared, collection, from, to string) (Config, error) {
	return inList(c, shared, collection, from, func(root *schema.Node, t map[string]any, n *schema.Node, l []any) error {
		if to = strings.TrimSpace(to); to == "" {
			return fmt.Errorf("Enter the new name")
		}
		if to == from {
			return nil
		}
		if entryOf(n, l, to) != nil {
			return fmt.Errorf("There is a %s named %q already", n.Name, to)
		}
		if err := point(usesOf(root, t, collection), collection, from, to); err != nil {
			return err
		}
		entryOf(n, l, from)[n.Key] = to
		return nil
	})
}

// ReplaceEntry returns c without an entry of collection. What named it names
// another entry of that list instead, or an address object or file type that every firewall knows.
func ReplaceEntry(c Config, shared, collection, name, with string) (Config, error) {
	return inList(c, shared, collection, name, func(root *schema.Node, t map[string]any, n *schema.Node, l []any) error {
		if with == name || entryOf(n, l, with) == nil && !(collection == "addresses" && knownAddress(with)) && !(collection == "fileTypes" && knownFileType(with)) {
			return fmt.Errorf("Choose another %s to use instead", n.Name)
		}
		uses := usesOf(root, t, collection)
		// Gone first, so that it does not count as a place that uses the other.
		parts := strings.Split(collection, ".")
		at := t
		for _, p := range parts[:len(parts)-1] {
			at, _ = at[p].(map[string]any)
		}
		at[n.JSON] = slices.DeleteFunc(l, func(x any) bool {
			m, _ := x.(map[string]any)
			return m[n.Key] == name
		})
		return point(uses, collection, name, with)
	})
}

// inList runs change on the generic form of c. An entry of collection has the name.
func inList(c Config, shared, collection, name string, change func(root *schema.Node, t map[string]any, n *schema.Node, l []any) error) (Config, error) {
	whole := toMap(c)
	root, t, err := scope(whole, shared)
	if err != nil {
		return c, err
	}
	n, l := listOf(root, t, collection)
	if n == nil {
		return c, fmt.Errorf("%q is not a list of named entries", collection)
	}
	if entryOf(n, l, name) == nil {
		return c, fmt.Errorf("There is no %s named %q", n.Name, name)
	}
	if err := change(root, t, n, l); err != nil {
		return c, err
	}
	b, err := json.Marshal(whole)
	if err != nil {
		return c, err
	}
	var out Config
	return out, json.Unmarshal(b, &out)
}

// point lets everything that names the entry from of collection name to.
func point(uses []use, collection, from, to string) error {
	self := append(strings.Split(collection, "."), to)
	var unclear error
	for _, u := range uses {
		u.references(collection, from, func(path, others []string) string {
			for _, o := range others {
				if x, l := listOf(u.root, u.t, o); x != nil && entryOf(x, l, from) != nil {
					unclear = fmt.Errorf("There is also a %s named %q, so it is not clear which of the two %s means. Change it there first", x.Name, from, strings.Join(path, " "))
				}
			}
			// A group can't be a member of itself.
			if len(path) > len(self) && slices.Equal(path[:len(self)], self) {
				return ""
			}
			return to
		})
	}
	return unclear
}
