package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/schema"
)

// inTable makes text safe inside a table of Markdown.
var inTable = strings.NewReplacer("|", `\|`, "<", "&lt;", "\n", " ")

// WriteCommands writes the page of the documentation that lists all commands.
func WriteCommands(w io.Writer) {
	fmt.Fprint(w, "# Commands\n\nWords can be shortened as long as they are clear. `?` lists what can come next.\n\n")
	section := func(title, about string, cs []command) {
		fmt.Fprintf(w, "## %s\n\n%s\n\n| Command | |\n| --- | --- |\n", title, about)
		var walk func(prefix string, cs []command)
		walk = func(prefix string, cs []command) {
			for _, x := range cs {
				fmt.Fprintf(w, "| `%s%s` | %s |\n", prefix, x.word, inTable.Replace(x.help))
				if x.word != "run" { // the same as show outside configuration mode
					walk(prefix+x.word+" ", x.next)
				}
			}
		}
		walk("", cs)
		fmt.Fprintln(w)
	}
	section("After signing in", "The prompt ends in `>`.", operational)
	section("While configuring", "`configure` leads here, and the prompt ends in `#`.", configuration)
}

// Known tells whether line starts with a command that exists, for the examples
// in the documentation.
func Known(line []string, configuring bool) error {
	cs := operational
	if configuring {
		cs = configuration
	}
	for _, w := range line {
		i := -1
		for n, x := range cs {
			if x.word == w {
				i = n
			}
		}
		if i < 0 {
			return fmt.Errorf("%q is not a command", w)
		}
		if cs[i].args != nil || len(cs[i].next) == 0 {
			return nil
		}
		cs = cs[i].next
	}
	return nil
}

// WriteSettings writes the page of the documentation that lists all settings.
func WriteSettings(w io.Writer) {
	fmt.Fprint(w, `# Settings

Everything that can follow `+"`set`"+`, made from the API specification of this version. For example,
the setting `+"`vlan-id`"+` of an `+"`interface`"+` is written `+"`set interface guest vlan-id 20`"+`.

`)
	for _, n := range schema.Root.Children {
		fmt.Fprintf(w, "## %s\n\n", n.Name)
		if n.Description != "" {
			fmt.Fprintf(w, "%s.\n\n", strings.TrimSuffix(inTable.Replace(n.Description), "."))
		}
		if n.Ordered {
			fmt.Fprint(w, "The order matters. `move` changes it.\n\n")
		}
		name := n.Name
		if n.Kind == schema.Collection {
			name += " <" + n.Key + ">"
		}
		fmt.Fprintf(w, "```\nset %s ...\n```\n\n| Setting | Value | |\n| --- | --- | --- |\n", name)
		settings(w, n, "")
		fmt.Fprintln(w)
	}
}

func settings(w io.Writer, n *schema.Node, prefix string) {
	for _, x := range n.Children {
		if n.Kind == schema.Collection && x.JSON == n.Key {
			continue
		}
		help := inTable.Replace(x.Description)
		switch x.Kind {
		case schema.Object:
			fmt.Fprintf(w, "| `%s%s` | | %s |\n", prefix, x.Name, help)
			settings(w, x, prefix+x.Name+" ")
			continue
		case schema.Collection:
			at := fmt.Sprintf("%s%s <%s> ", prefix, x.Name, x.Key)
			fmt.Fprintf(w, "| `%s` | several | %s |\n", strings.TrimSpace(at), help)
			settings(w, x, at)
			continue
		}
		value := x.Type
		switch {
		case len(x.Enum) > 0:
			value = "`" + strings.Join(x.Enum, "`, `") + "`"
		case x.Secret:
			value = "secret"
		case x.Type == "boolean":
			value = "yes or no"
		case x.Type == "integer":
			value = "number"
		case x.Type == "string":
			value = "text"
		}
		if x.Kind == schema.List {
			value += ", several"
		}
		if x.Default != nil && x.Default != "" && x.Default != 0 {
			value += fmt.Sprintf(". Starts as `%v`", x.Default)
		}
		fmt.Fprintf(w, "| `%s%s` | %s | %s |\n", prefix, x.Name, value, help)
	}
}
