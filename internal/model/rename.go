package model

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/schema"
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

// references calls f for every value in t that names the entry of collection.
// f returns what to put there. Others are the collections besides it where the
// value can come from.
func references(root *schema.Node, t map[string]any, collection, name string, f func(path, others []string) string) {
	// A host name can be the same as the name of an object that does not fit.
	var c Config
	if b, err := json.Marshal(t); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	objects := objectsOf(c)
	means := func(n *schema.Node) bool {
		if !slices.Contains(n.Refs, collection) {
			return false
		}
		if n.Object != "host" {
			return true
		}
		_, err := stands(objects, n, name)
		return err == nil
	}
	others := func(n *schema.Node) []string {
		return slices.DeleteFunc(slices.Clone(n.Refs), func(s string) bool { return s == collection })
	}
	var walk func(n *schema.Node, at map[string]any, path []string)
	walk = func(n *schema.Node, at map[string]any, path []string) {
		for _, x := range n.Children {
			here := join(path, x.JSON)
			switch v := at[x.JSON].(type) {
			case string:
				if v == name && means(x) {
					at[x.JSON] = f(here, others(x))
				}
			case map[string]any:
				walk(x, v, here)
			case []any:
				for i, e := range v {
					switch e := e.(type) {
					case string:
						if e == name && means(x) {
							v[i] = f(here, others(x))
						}
						// A target starts with the name of its provider.
						if collection == "aiGateway.providers" && here[0] == "aiGateway" && x.JSON == "targets" {
							if p, model, ok := AiTarget(e); ok && p == name {
								v[i] = f(here, nil) + "/" + model
							}
						}
					case map[string]any:
						// A shared configuration has names of its own.
						if n == schema.Root.At("central") && x.JSON == "shared" {
							e = map[string]any{x.Key: e[x.Key], "firewalls": e["firewalls"]}
						}
						key, _ := e[x.Key].(string)
						walk(x, e, join(here, key))
					}
				}
			}
		}
	}
	walk(root, t, nil)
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
	references(root, t, collection, name, func(path, _ []string) string {
		out = append(out, api.Reference{Path: path})
		return name
	})
	return out, nil
}

// Rename returns c with another name for an entry of collection, also in all
// settings that name it.
func Rename(c Config, shared, collection, from, to string) (Config, error) {
	whole := toMap(c)
	root, t, err := scope(whole, shared)
	if err != nil {
		return c, err
	}
	n, l := listOf(root, t, collection)
	if n == nil {
		return c, fmt.Errorf("%q is not a list of named entries", collection)
	}
	e := entryOf(n, l, from)
	if e == nil {
		return c, fmt.Errorf("There is no %s named %q", n.Name, from)
	}
	if to = strings.TrimSpace(to); to == "" {
		return c, fmt.Errorf("Enter the new name")
	}
	if to == from {
		return c, nil
	}
	if entryOf(n, l, to) != nil {
		return c, fmt.Errorf("There is a %s named %q already", n.Name, to)
	}
	unclear := ""
	references(root, t, collection, from, func(path, others []string) string {
		for _, o := range others {
			if x, l := listOf(root, t, o); x != nil && entryOf(x, l, from) != nil {
				unclear = fmt.Sprintf("There is also a %s named %q, so it is not clear which of the two %s means. Change it there first", x.Name, from, strings.Join(path, " "))
			}
		}
		return to
	})
	if unclear != "" {
		return c, fmt.Errorf("%s", unclear)
	}
	e[n.Key] = to
	b, err := json.Marshal(whole)
	if err != nil {
		return c, err
	}
	var out Config
	return out, json.Unmarshal(b, &out)
}
