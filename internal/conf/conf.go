// Package conf reads, writes and edits the configuration as text. It follows
// the API's configuration model, so new settings appear by themselves.
package conf

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// Tree is a configuration as generic JSON.
type Tree = map[string]any

// ToTree turns c into generic JSON.
func ToTree(c api.Config) (Tree, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var t Tree
	return t, json.Unmarshal(b, &t)
}

// FromTree is the reverse of ToTree.
func FromTree(t Tree) (api.Config, error) {
	var c api.Config
	b, err := json.Marshal(t)
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

// Pick finds a word by its full name or a unique beginning, as in "int" for
// "interface".
func Pick(word string, options []string) (string, error) {
	if slices.Contains(options, word) {
		return word, nil
	}
	var hits []string
	for _, o := range options {
		if strings.HasPrefix(o, word) {
			hits = append(hits, o)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return "", fmt.Errorf("unknown word %q", word)
	}
	return "", fmt.Errorf("%q can mean %s", word, strings.Join(hits, ", "))
}

func names(ns []*schema.Node) []string {
	var out []string
	for _, n := range ns {
		out = append(out, n.Name)
	}
	return out
}

// Settable leaves out the property that names an entry.
func Settable(n *schema.Node) []*schema.Node {
	return slices.DeleteFunc(n.Shown(), func(c *schema.Node) bool {
		return n.Kind == schema.Collection && c.JSON == n.Key
	})
}

// instead says what took the place of parts that earlier versions had.
var instead = map[string]string{
	"source-nat":        "is part of the policies now. Use: set policy NAME sender, or set standard NAME to ZONE sender use outgoing",
	"destination-nat":   "is part of the policies now. Use: set policy NAME send-to address ADDRESS",
	"route-policy":      "is part of the policies now. Use: set policy NAME way-out",
	"published-service": "is part of the policies now. Use: set server-pool NAME server, and set policy NAME send-to pool NAME",
	"reason":            "is part of the quarantine rules now. Use: set quarantine rule NAME trigger",
	"severity":          "is part of the quarantine rules now. Use: set quarantine rule NAME severity",
	"exception":         "is a quarantine override now. Use: set quarantine override NAME device",
}

// Child finds the setting of n that word names.
func Child(n *schema.Node, word string) (*schema.Node, error) {
	if c := n.Child(word); c != nil && c.Legacy {
		return nil, fmt.Errorf("%s %s", word, instead[word])
	}
	name, err := Pick(word, names(Settable(n)))
	if err != nil {
		return nil, err
	}
	return n.Child(name), nil
}

// older is Child for a word that may come from an earlier version.
func older(n *schema.Node, word string) (*schema.Node, error) {
	if c := n.Child(word); c != nil && (c.Legacy || n.Kind == schema.Collection && word == schema.ID) {
		return c, nil
	}
	return Child(n, word)
}

// Entry finds an entry of a collection by its key.
func Entry(n *schema.Node, holder Tree, key string) (Tree, int) {
	list, _ := holder[n.JSON].([]any)
	for i, e := range list {
		if m, ok := e.(Tree); ok && m[n.Key] == key {
			return m, i
		}
	}
	return nil, -1
}

func value(n *schema.Node, word string) (any, error) {
	if len(n.Enum) > 0 {
		v, err := Pick(word, n.Enum)
		if err != nil {
			return nil, fmt.Errorf("%s: use %s", n.Name, strings.Join(n.Enum, ", "))
		}
		return v, nil
	}
	switch n.Type {
	case "integer":
		i, err := strconv.Atoi(word)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a number", n.Name, word)
		}
		return i, nil
	case "boolean":
		v, err := Pick(word, []string{"true", "false"})
		if err != nil {
			return nil, fmt.Errorf("%s: use true or false", n.Name)
		}
		return v == "true", nil
	}
	return word, nil
}

// Set changes t as told by words, such as "policy web from inside to outside".
func Set(t Tree, words []string) error { return set(t, words, Child) }

// SetOlder is Set for words that may come from an earlier version.
func SetOlder(t Tree, words []string) error { return set(t, words, older) }

func set(t Tree, words []string, child func(*schema.Node, string) (*schema.Node, error)) error {
	n, at, rest := schema.Root, t, words
	for len(rest) > 0 {
		c, err := child(n, rest[0])
		if err != nil {
			return err
		}
		rest = rest[1:]
		switch c.Kind {
		case schema.Object:
			m, ok := at[c.JSON].(Tree)
			if !ok {
				m = Tree{}
				at[c.JSON] = m
			}
			n, at = c, m
			if len(rest) == 0 {
				return fmt.Errorf("%s: say what to set", c.Name)
			}
		case schema.Collection:
			if len(rest) == 0 {
				return fmt.Errorf("%s: give a name", c.Name)
			}
			key := rest[0]
			rest = rest[1:]
			m, _ := Entry(c, at, key)
			if m == nil {
				m = add(c, at, key)
			}
			n, at = c, m
		default:
			if len(rest) == 0 && c.Type != "boolean" {
				return fmt.Errorf("%s: give a value", c.Name)
			}
			if c.Type == "boolean" {
				// "log" alone means "log true".
				if len(rest) == 0 || (rest[0] != "true" && rest[0] != "false") {
					at[c.JSON] = true
					continue
				}
			}
			v, err := value(c, rest[0])
			if err != nil {
				return err
			}
			rest = rest[1:]
			if c.Kind == schema.List {
				list, _ := at[c.JSON].([]any)
				if !slices.ContainsFunc(list, func(x any) bool { return x == v }) {
					list = append(list, v)
				}
				at[c.JSON] = list
			} else {
				at[c.JSON] = v
			}
		}
	}
	return nil
}

// add appends an entry with nothing but its key and required settings.
func add(c *schema.Node, at Tree, key string) Tree {
	m := Tree{c.Key: key}
	for _, d := range c.Children {
		if d.Required && d.JSON != c.Key {
			m[d.JSON] = initial(d)
		}
	}
	list, _ := at[c.JSON].([]any)
	at[c.JSON] = append(list, m)
	return m
}

func initial(n *schema.Node) any {
	switch {
	case n.Kind != schema.Leaf:
		return []any{}
	case n.Default != nil:
		return n.Default
	case n.Type == "integer":
		return 0
	case n.Type == "boolean":
		return false
	}
	return ""
}

// Delete removes what words name: an entry, a setting, or one value of a list.
func Delete(t Tree, words []string) error {
	if len(words) == 0 {
		return fmt.Errorf("say what to delete")
	}
	n, at, rest := schema.Root, t, words
	for {
		c, err := Child(n, rest[0])
		if err != nil {
			return err
		}
		rest = rest[1:]
		switch c.Kind {
		case schema.Object:
			m, _ := at[c.JSON].(Tree)
			if len(rest) == 0 || m == nil {
				return fmt.Errorf("%s: say what to delete", c.Name)
			}
			n, at = c, m
		case schema.Collection:
			if len(rest) == 0 {
				return fmt.Errorf("%s: say which one", c.Name)
			}
			m, i := Entry(c, at, rest[0])
			if m == nil {
				return fmt.Errorf("there is no %s %q", c.Name, rest[0])
			}
			if rest = rest[1:]; len(rest) == 0 {
				at[c.JSON] = slices.Delete(at[c.JSON].([]any), i, i+1)
				return nil
			}
			n, at = c, m
		default:
			if c.Kind == schema.List && len(rest) == 1 {
				v, err := value(c, rest[0])
				if err != nil {
					return err
				}
				list, _ := at[c.JSON].([]any)
				i := slices.IndexFunc(list, func(x any) bool { return fmt.Sprint(x) == fmt.Sprint(v) })
				if i < 0 {
					return fmt.Errorf("%s has no %q", c.Name, rest[0])
				}
				at[c.JSON] = slices.Delete(list, i, i+1)
				return nil
			}
			if len(rest) > 0 {
				return fmt.Errorf("unexpected %q", rest[0])
			}
			if c.Required {
				at[c.JSON] = initial(c)
			} else {
				delete(at, c.JSON)
			}
			return nil
		}
	}
}

var errMove = errors.New("use: move policy <name> before|after <name>, or the words that lead to another list, such as quarantine rule")

// Move puts an entry of an ordered list before or after another, such as
// "policy web before default".
func Move(t Tree, words []string) error {
	if len(words) < 4 {
		return errMove
	}
	c, err := Child(schema.Root, words[0])
	if err != nil {
		return err
	}
	// The list can be inside something else, such as the rules of quarantine.
	for words = words[1:]; len(words) != 3; {
		var in Tree
		switch {
		case c.Kind == schema.Object:
			in, _ = t[c.JSON].(Tree)
		case c.Kind == schema.Collection:
			in, _ = Entry(c, t, words[0])
			words = words[1:]
		}
		if in == nil || len(words) < 4 {
			return errMove
		}
		if c, err = Child(c, words[0]); err != nil {
			return err
		}
		t, words = in, words[1:]
	}
	if c.Kind != schema.Collection || !c.Ordered {
		return fmt.Errorf("the order of %s entries has no effect", c.Name)
	}
	where, err := Pick(words[1], []string{"before", "after"})
	if err != nil {
		return err
	}
	m, i := Entry(c, t, words[0])
	if _, j := Entry(c, t, words[2]); m == nil || j < 0 || i == j {
		return fmt.Errorf("name two different %s entries", c.Name)
	}
	list := slices.Delete(t[c.JSON].([]any), i, i+1)
	t[c.JSON] = list
	_, j := Entry(c, t, words[2])
	if where == "after" {
		j++
	}
	t[c.JSON] = slices.Insert(list, j, any(m))
	return nil
}

// Quote writes a word so that Split and Parse read it back.
func Quote(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\n\"\\|?;#{}[]") {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
	}
	return s
}

// unescape returns what \ followed by r stands for inside quotes.
func unescape(r rune) rune {
	if r == 'n' {
		return '\n'
	}
	return r
}

// Split cuts a line into words. Quotes keep spaces together.
func Split(line string) ([]string, error) {
	var out []string
	var cur strings.Builder
	in, quoted, escaped := false, false, false
	for _, r := range line {
		switch {
		case escaped:
			cur.WriteRune(unescape(r))
			escaped = false
		case r == '\\' && quoted:
			escaped = true
		case r == '"':
			quoted = !quoted
			in = true
		case (r == ' ' || r == '\t') && !quoted:
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if quoted {
		return nil, fmt.Errorf("a quote is not closed")
	}
	if in {
		out = append(out, cur.String())
	}
	return out, nil
}

// Commands writes the set commands that build what is below path.
func Commands(t Tree, path []string) ([]string, error) {
	n, at, prefix, err := walk(t, path)
	if err != nil {
		return nil, err
	}
	var out []string
	commands(n, at, prefix, &out)
	return out, nil
}

// walk follows path and returns where it ends. For a whole collection, a
// setting or a list, the node is wrapped so that only it is shown.
func walk(t Tree, path []string) (*schema.Node, Tree, []string, error) {
	n, at := schema.Root, t
	prefix := []string{"set"}
	for i := 0; i < len(path); i++ {
		c, err := Child(n, path[i])
		if err != nil {
			return nil, nil, nil, err
		}
		last := i == len(path)-1
		switch {
		case c.Kind == schema.Object:
			m, _ := at[c.JSON].(Tree)
			n, at, prefix = c, m, append(prefix, c.Name)
		case c.Kind == schema.Collection && !last:
			i++
			m, _ := Entry(c, at, path[i])
			if m == nil {
				return nil, nil, nil, fmt.Errorf("there is no %s %q", c.Name, path[i])
			}
			n, at, prefix = c, m, append(prefix, c.Name, Quote(path[i]))
		default:
			return &schema.Node{Kind: schema.Object, Children: []*schema.Node{c}}, at, prefix, nil
		}
	}
	return n, at, prefix, nil
}

func commands(n *schema.Node, at Tree, prefix []string, out *[]string) {
	emit := func(words ...string) { *out = append(*out, strings.Join(slices.Concat(prefix, words), " ")) }
	before := len(*out)
	for _, c := range Settable(n) {
		v := at[c.JSON]
		switch c.Kind {
		case schema.Object:
			if m, ok := v.(Tree); ok {
				commands(c, m, append(slices.Clone(prefix), c.Name), out)
			}
		case schema.Collection:
			list, _ := v.([]any)
			for _, e := range list {
				m := e.(Tree)
				commands(c, m, append(slices.Clone(prefix), c.Name, Quote(fmt.Sprint(m[c.Key]))), out)
			}
		case schema.List:
			list, _ := v.([]any)
			for _, e := range list {
				emit(c.Name, Quote(Text(e)))
			}
		case schema.Leaf:
			if v != nil && v != "" && (v != false || c.False) {
				emit(c.Name, Quote(Text(v)))
			}
		}
	}
	if n.Kind == schema.Collection && len(*out) == before {
		emit()
	}
}

// Text writes a value as a word.
func Text(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// Block writes what is below path in nested form.
func Block(t Tree, path []string) (string, error) { return BlockWith(t, path, nil) }

// File writes all of t for the configuration file, with the uuid of every entry, so
// that an entry with another name is still known as the same one.
func File(t Tree) string {
	var b strings.Builder
	block(&b, schema.Root, t, "", nil, nil, true)
	return b.String()
}

// BlockWith also writes notes as comments. They are found by the words of the
// part they are about, as PathWords gives them.
func BlockWith(t Tree, path []string, notes map[string]string) (string, error) {
	n, at, prefix, err := walk(t, path)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	block(&b, n, at, "", prefix[1:], notes, false)
	return b.String(), nil
}

func block(b *strings.Builder, n *schema.Node, at Tree, indent string, path []string, notes map[string]string, ids bool) {
	if id, _ := at[schema.ID].(string); ids && n.Kind == schema.Collection && id != "" {
		fmt.Fprintf(b, "%s%s %s;\n", indent, schema.ID, Quote(id))
	}
	for _, c := range Settable(n) {
		v := at[c.JSON]
		here := append(slices.Clone(path), c.Name)
		note := func(words []string) string {
			if s := notes[strings.Join(words, " ")]; s != "" {
				return " # " + s
			}
			return ""
		}
		switch c.Kind {
		case schema.Object:
			var in strings.Builder
			m, _ := v.(Tree)
			if block(&in, c, m, indent+"    ", here, notes, ids); in.Len() > 0 {
				fmt.Fprintf(b, "%s%s {\n%s%s}\n", indent, c.Name, in.String(), indent)
			}
		case schema.Collection:
			list, _ := v.([]any)
			for _, e := range list {
				m := e.(Tree)
				key := Quote(fmt.Sprint(m[c.Key]))
				entry := append(slices.Clone(here), key)
				fmt.Fprintf(b, "%s%s %s {%s\n", indent, c.Name, key, note(entry))
				block(b, c, m, indent+"    ", entry, notes, ids)
				fmt.Fprintf(b, "%s}\n", indent)
			}
		case schema.List:
			if list, _ := v.([]any); len(list) == 1 {
				fmt.Fprintf(b, "%s%s %s;%s\n", indent, c.Name, Quote(Text(list[0])), note(here))
			} else if len(list) > 1 {
				var ws []string
				for _, e := range list {
					ws = append(ws, Quote(Text(e)))
				}
				fmt.Fprintf(b, "%s%s [ %s ];%s\n", indent, c.Name, strings.Join(ws, " "), note(here))
			}
		case schema.Leaf:
			if v == true {
				fmt.Fprintf(b, "%s%s;%s\n", indent, c.Name, note(here))
			} else if v != nil && v != "" && (v != false || c.False) {
				fmt.Fprintf(b, "%s%s %s;%s\n", indent, c.Name, Quote(Text(v)), note(here))
			}
		}
	}
}

// PathWords turns an API path into command line words.
func PathWords(path []string) string {
	n := schema.Root
	var out []string
	for i := 0; i < len(path); i++ {
		c := n.ByJSON(path[i])
		if c == nil {
			out = append(out, path[i:]...)
			break
		}
		out = append(out, c.Name)
		if c.Kind == schema.Collection && i+1 < len(path) {
			i++
			out = append(out, Quote(path[i]))
		}
		n = c
	}
	return strings.Join(out, " ")
}
