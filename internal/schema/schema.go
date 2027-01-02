// Package schema reads the configuration model from the OpenAPI file, so that
// the command line and the comparison of versions follow it without own lists.
package schema

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	apispec "github.com/azrtydxb/Kuvryn-Guard/api"
)

// ID is the property that an entry of a collection is recognised by, whatever its
// name is. People meet it only in the configuration file.
const ID = "uuid"

// Kind is the shape of a node.
type Kind int

const (
	Object     Kind = iota // fixed set of children
	Collection             // list of entries, each identified by Key
	List                   // list of plain values
	Leaf                   // one value
)

// Node describes one part of the configuration.
type Node struct {
	Kind        Kind
	JSON        string // property name in the API
	Name        string // word on the command line
	Description string
	Type        string // string, integer or boolean, for Leaf and List
	Enum        []string
	Secret      bool
	Required    bool
	Default     any
	Refs        []string // collections that offer completions
	Values      []string // completions besides those
	Object      string   // address, network or host, where the name of an address object stands for what is typed
	Key         string   // identifying property, for Collection
	Ordered     bool
	Children    []*Node // of an Object, or of a Collection's entries
	// Legacy parts are read and turned into others, and never shown.
	Legacy bool
	// False is a value of its own here, not the same as nothing. It is so for
	// the settings of shared configurations, which can turn something off.
	False bool
}

// Child finds a child by its command line word.
func (n *Node) Child(name string) *Node {
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Shown lists the children that people see and enter.
func (n *Node) Shown() []*Node {
	return slices.DeleteFunc(slices.Clone(n.Children), func(c *Node) bool { return c.Legacy || n.Kind == Collection && c.JSON == ID })
}

// ByJSON finds a child by its property name.
func (n *Node) ByJSON(name string) *Node {
	for _, c := range n.Children {
		if c.JSON == name {
			return c
		}
	}
	return nil
}

// Root is the whole configuration.
var Root = mustLoad()

func mustLoad() *Node {
	var doc yaml.Node
	if err := yaml.Unmarshal(apispec.YAML, &doc); err != nil {
		panic(err)
	}
	schemas := get(get(doc.Content[0], "components"), "schemas")
	root := build("", get(schemas, "Config"), schemas, nil)
	sayFalse(root.At("central.shared.config"))
	return root
}

// sayFalse marks the settings below n. Entries of lists are shared as a whole,
// so there nothing and false stay the same.
func sayFalse(n *Node) {
	for _, c := range n.Children {
		switch {
		case c.Kind == Object:
			sayFalse(c)
		case c.Kind == Leaf && c.Type == "boolean":
			c.False = true
		}
	}
}

func get(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func text(n *yaml.Node, key string) string {
	if v := get(n, key); v != nil {
		return strings.TrimSpace(v.Value)
	}
	return ""
}

func list(n *yaml.Node, key string) []string {
	var out []string
	if v := get(n, key); v != nil {
		for _, c := range v.Content {
			out = append(out, c.Value)
		}
	}
	return out
}

func deref(n, schemas *yaml.Node) *yaml.Node {
	if ref := text(n, "$ref"); ref != "" {
		target := get(schemas, strings.TrimPrefix(ref, "#/components/schemas/"))
		if target == nil {
			panic(fmt.Sprintf("schema %s not found", ref))
		}
		return target
	}
	return n
}

// dynamicOnly are properties that only take a dynamic address object.
var dynamicOnly = []string{"addSourceTo", "object"}

// build describes the property json. omit lists what to leave out below it, next
// to what raw says itself.
func build(json string, raw, schemas *yaml.Node, omit []string) *Node {
	s := deref(raw, schemas)
	n := &Node{JSON: json, Name: json, Description: strings.Join(strings.Fields(text(s, "description")), " ")}
	if v := text(raw, "description"); v != "" { // next to a $ref it says more about this place
		n.Description = strings.Join(strings.Fields(v), " ")
	}
	if v := text(s, "x-cli-name"); v != "" {
		n.Name = v
	}
	n.Refs = list(s, "x-ref")
	if slices.Contains(n.Refs, "addresses") && !slices.Contains(dynamicOnly, json) {
		// Names of the address plan work like address objects.
		n.Refs = append(n.Refs, "subnets", "allocations")
	}
	if n.Object = text(s, "x-object"); n.Object != "" {
		n.Description = strings.TrimSuffix(n.Description, ".") + ". The name of an address object works too"
	}
	n.Values = list(s, "x-cli-values")
	n.Key = text(s, "x-cli-key")
	n.Ordered = text(s, "x-cli-ordered") == "true"
	n.Legacy = text(s, "x-legacy") == "true"
	if d := get(s, "default"); d != nil {
		_ = d.Decode(&n.Default)
	}
	switch text(s, "type") {
	case "object":
		n.Kind = Object
		n.Children = children(s, schemas, append(list(raw, "x-cli-omit"), omit...))
	case "array":
		item := deref(get(s, "items"), schemas)
		if text(item, "type") == "object" {
			n.Kind = Collection
			n.Children = children(item, schemas, append(list(get(s, "items"), "x-cli-omit"), omit...))
		} else {
			n.Kind = List
			n.Type = text(item, "type")
			n.Enum = list(item, "enum")
			n.Secret = text(item, "format") == "password"
		}
	default:
		n.Kind = Leaf
		n.Type = text(s, "type")
		n.Enum = list(s, "enum")
		n.Secret = text(s, "format") == "password"
	}
	return n
}

func children(s, schemas *yaml.Node, omit []string) []*Node {
	required := list(s, "required")
	var out []*Node
	props := get(s, "properties")
	for i := 0; i+1 < len(props.Content); i += 2 {
		if slices.Contains(omit, props.Content[i].Value) {
			continue
		}
		var below []string
		for _, o := range omit {
			if rest, ok := strings.CutPrefix(o, props.Content[i].Value+"."); ok {
				below = append(below, rest)
			}
		}
		c := build(props.Content[i].Value, props.Content[i+1], schemas, below)
		c.Required = slices.Contains(required, c.JSON)
		out = append(out, c)
	}
	return out
}

// At follows property names, such as "central.firewalls". It returns nil when
// there is no such part.
func (n *Node) At(path string) *Node {
	for _, p := range strings.Split(path, ".") {
		if n = n.ByJSON(p); n == nil {
			return nil
		}
	}
	return n
}

// Secrets changes every secret in the configuration t, given as generic JSON,
// with f. path has command line words and entry names.
func Secrets(t map[string]any, f func(path []string, value string) (string, error)) error {
	return secrets(Root, t, nil, f)
}

func secrets(n *Node, at map[string]any, path []string, f func([]string, string) (string, error)) error {
	for _, c := range n.Children {
		here := append(slices.Clone(path), c.Name)
		switch v := at[c.JSON].(type) {
		case map[string]any:
			if err := secrets(c, v, here, f); err != nil {
				return err
			}
		case []any:
			for i, e := range v {
				if m, ok := e.(map[string]any); ok {
					if err := secrets(c, m, append(slices.Clone(here), fmt.Sprint(m[c.Key])), f); err != nil {
						return err
					}
				} else if s, ok := e.(string); ok && c.Secret && s != "" {
					var err error
					if v[i], err = f(here, s); err != nil {
						return err
					}
				}
			}
		case string:
			if c.Secret && v != "" {
				var err error
				if at[c.JSON], err = f(here, v); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Summary is the one-line description of an API operation.
func Summary(operation string) string {
	if s, ok := summaries()[strings.ToLower(operation)]; ok {
		return s
	}
	return operation
}

var summaries = sync.OnceValue(func() map[string]string {
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string `yaml:"operationId"`
			Summary     string
		}
	}
	if err := yaml.Unmarshal(apispec.YAML, &doc); err != nil {
		panic(err)
	}
	out := map[string]string{}
	for _, p := range doc.Paths {
		for _, o := range p {
			out[strings.ToLower(o.OperationID)] = o.Summary
		}
	}
	return out
})
