package cli

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	apispec "github.com/azrtydxb/Kuvryn-Guard/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// What the firewall can do has to be in the API, the web interface, the command
// line and the documentation. Settings are in the API and on the command line by
// themselves, and everything goes through the API. These tests look for the rest.
//
// What does not belong everywhere is in testdata/everywhere.yaml with the reason.
// What is still missing from earlier is there too, and that list only gets shorter.
//
// They read code and text, they do not use them. A setting with a common name, such
// as address, can be missing in a page and still be found elsewhere in the same file.

type lacking struct {
	NotNeeded map[string]string `yaml:"not-needed"`
	Missing   []string          `yaml:"missing"`
}

func readLacking(t *testing.T, name string) map[string]lacking {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]lacking
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// compare fails for what is missing and not listed, and tells what can go from the list.
// all holds everything that was looked at, and missing what was not found.
func compare(t *testing.T, where string, all, missing []string, todo func(x string) string) {
	t.Helper()
	l, ok := readLacking(t, "testdata/everywhere.yaml")[where]
	if !ok {
		t.Fatalf("testdata/everywhere.yaml has no part %q", where)
	}
	if len(all) < 50 {
		t.Fatalf("found only %d things to look for", len(all))
	}
	// An entry also stands for everything below it.
	covers := func(entry, x string) bool { return x == entry || strings.HasPrefix(x, entry+" ") }
	for _, x := range missing {
		listed := slices.ContainsFunc(slices.Collect(maps.Keys(l.NotNeeded)), func(e string) bool { return covers(e, x) })
		if !listed && !slices.Contains(l.Missing, x) {
			t.Errorf("%s: %s, or say under %s, not-needed, in internal/cli/testdata/everywhere.yaml why it does not belong there", x, todo(x), where)
		}
	}
	for e, reason := range l.NotNeeded {
		if len(strings.Fields(reason)) < 3 {
			t.Errorf("%s: say in testdata/everywhere.yaml why it is not needed", e)
		}
		if !slices.ContainsFunc(all, func(x string) bool { return covers(e, x) }) {
			t.Errorf("%s: it does not exist any more, so take it out of %s, not-needed, in testdata/everywhere.yaml", e, where)
		}
	}
	// GitHub gives the list from before the pull request.
	if before := os.Getenv("EVERYWHERE_BEFORE"); before != "" {
		old := readLacking(t, before)[where].Missing
		for _, e := range l.Missing {
			if !slices.Contains(old, e) {
				t.Errorf("%s: make it instead of adding it to %s, missing, in testdata/everywhere.yaml", e, where)
			}
		}
	}
	for _, e := range l.Missing {
		if !slices.Contains(missing, e) {
			// Not an error, because a word can turn up in a guide by chance.
			t.Logf("%s: it is there now or gone, so it can go out of %s, missing, in testdata/everywhere.yaml", e, where)
		}
	}
}

// sources reads the files that match, without tests and generated ones.
func sources(t *testing.T, patterns ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range patterns {
		files, _ := filepath.Glob(p)
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") || strings.HasSuffix(f, ".d.ts") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			out[filepath.Clean(f)] = string(b)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no files: %v", patterns)
	}
	return out
}

func joined(files map[string]string) string {
	return strings.Join(slices.Collect(maps.Values(files)), "\n")
}

type operation struct{ id, method, path, summary string }

func operations(t *testing.T) []operation {
	t.Helper()
	var doc struct {
		Paths map[string]map[string]yaml.Node
	}
	if err := yaml.Unmarshal(apispec.YAML, &doc); err != nil {
		t.Fatal(err)
	}
	var out []operation
	for path, methods := range doc.Paths {
		for m, n := range methods {
			if !slices.Contains([]string{"get", "put", "post", "patch", "delete"}, m) {
				continue
			}
			var o struct {
				ID      string `yaml:"operationId"`
				Summary string
			}
			if err := n.Decode(&o); err != nil {
				t.Fatal(err)
			}
			out = append(out, operation{o.ID, strings.ToUpper(m), path, o.Summary})
		}
	}
	slices.SortFunc(out, func(a, b operation) int { return strings.Compare(a.id, b.id) })
	return out
}

// Each operation of the API is used by a command.
func TestOperationsOnTheCommandLine(t *testing.T) {
	code := joined(sources(t, "*.go", "../../cmd/kvguard/*.go"))
	var all, missing []string
	about := map[string]string{}
	for _, o := range operations(t) {
		all = append(all, o.id)
		about[o.id] = fmt.Sprintf("%s %s (%s)", o.method, o.path, o.summary)
		if !regexp.MustCompile(`\.(?i:` + o.id[:1] + `)` + o.id[1:] + `(WithBody)?\(`).MatchString(code) {
			missing = append(missing, o.id)
		}
	}
	compare(t, "operations-on-the-command-line", all, missing, func(x string) string {
		return "no command calls " + about[x] + ". Add one to operational or configuration in internal/cli/help.go that does"
	})
}

var (
	called  = regexp.MustCompile(`\.(GET|PUT|POST|PATCH|DELETE)\(\s*"([^"]+)"`)
	linked  = regexp.MustCompile("(?:\\$\\{base\\}|/api/v1)(/[^`\"?<\\s]*)")
	sent    = regexp.MustCompile("\\bsend\\(\\s*[\"`](/[a-z/-]+)")
	filled  = regexp.MustCompile(`\$\{[^}]*(?:\}|$)`)
	between = regexp.MustCompile(`\{\w+\}`)
)

// Each operation of the API is used by the web interface.
func TestOperationsInTheWebInterface(t *testing.T) {
	code := joined(webSources(t))
	used := map[string]bool{}
	for _, m := range called.FindAllStringSubmatch(code, -1) { // client.GET("/users/{name}")
		used[m[1]+m[2]] = true
	}
	for _, m := range linked.FindAllStringSubmatch(code, -1) { // ${base}/users/${name} in a link
		used[filled.ReplaceAllString(m[1], "{}")] = true
		used[filled.ReplaceAllString(m[1], "")] = true // what follows can be a question: ${name}${query}
	}
	for _, m := range sent.FindAllStringSubmatch(code, -1) { // send("/updates/file", or send(`/boot-files?name=
		used["PUT"+m[1]] = true
	}
	var all, missing []string
	about := map[string]string{}
	for _, o := range operations(t) {
		all = append(all, o.id)
		about[o.id] = fmt.Sprintf("%s %s (%s)", o.method, o.path, o.summary)
		if !used[o.method+o.path] && !used[between.ReplaceAllString(o.path, "{}")] {
			missing = append(missing, o.id)
		}
	}
	compare(t, "operations-in-the-web-interface", all, missing, func(x string) string {
		return "no page calls " + about[x] + ". Use it in web/src"
	})
}

func webSources(t *testing.T) map[string]string {
	out := sources(t, "../../web/src/*.ts", "../../web/src/*.tsx", "../../web/src/pages/*.tsx")
	for f, text := range out {
		out[f] = comments.ReplaceAllString(text, "")
	}
	return out
}

var (
	comments   = regexp.MustCompile(`(?s:/\*.*?\*/)|(?m:(?:^|\s)//.*$)`)
	imports    = regexp.MustCompile(`import (?:type )?(?:\w+, )?\{([^}]*)\} from "(\.[^"]*)"`)
	top        = regexp.MustCompile(`(?m)^(?:export )?(?:async )?(?:const|let|function) (\w+)`)
	identifier = regexp.MustCompile(`\w+`)
	// How code names a setting that it changes: key: "tunnel.mtu" or "mtu", mtu: 1, .mtu = 1, and { mtu }.
	changes = []*regexp.Regexp{
		regexp.MustCompile(`"(?:[\w-]+\.)*([\w-]+)"`),
		regexp.MustCompile(`"([\w.-]+)"`),
		regexp.MustCompile(`(\w+)\??:`),
		regexp.MustCompile(`\.(\w+) (?:\?\?)?=[^=]`),
		regexp.MustCompile(`[{,]\s*(\w+)\b`),
	}
)

// webText is what one file of the web interface says itself, and what it takes from others.
type webText struct{ words, settings map[string]bool }

func settingsIn(text string) map[string]bool {
	out := map[string]bool{}
	for i, r := range changes {
		for _, m := range r.FindAllStringSubmatchIndex(text, -1) {
			if i == len(changes)-1 { // only { mtu } and { a, mtu }, not f(a, mtu)
				if rest := strings.TrimLeft(text[m[3]:], " \n"); rest == "" || rest[0] != ',' && rest[0] != '}' {
					continue
				}
			}
			out[text[m[2]:m[3]]] = true
		}
	}
	return out
}

func wordsIn(text string) map[string]bool {
	out := map[string]bool{}
	for _, w := range identifier.FindAllString(text, -1) {
		out[w] = true
	}
	return out
}

// declarations splits a file into its functions and constants.
func declarations(text string) map[string]string {
	out := map[string]string{}
	at := top.FindAllStringSubmatchIndex(text, -1)
	for i, m := range at {
		end := len(text)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		out[text[m[2]:m[3]]] = text[m[0]:end]
	}
	return out
}

// webTexts reads the web interface. Each file gets the settings in the functions
// and constants that it imports, and in what those use in their own file.
func webTexts(t *testing.T) map[string]webText {
	files := webSources(t)
	parts := map[string]map[string]string{}
	for f, text := range files {
		parts[f] = declarations(text)
	}
	out := map[string]webText{}
	for f, text := range files {
		if slices.Contains([]string{"main.tsx", "find.tsx", "cards.tsx"}, filepath.Base(f)) {
			continue // they name everything and change nothing
		}
		w := webText{wordsIn(text), settingsIn(text)}
		for _, m := range imports.FindAllStringSubmatch(text, -1) {
			from := filepath.Join(filepath.Dir(f), m[2])
			if _, ok := files[from+".tsx"]; ok {
				from += ".tsx"
			} else {
				from += ".ts"
			}
			todo, seen := identifier.FindAllString(m[1], -1), map[string]bool{}
			for len(todo) > 0 {
				name := todo[0]
				todo = todo[1:]
				body, ok := parts[from][name]
				if !ok || seen[name] {
					continue
				}
				seen[name] = true
				maps.Copy(w.settings, settingsIn(body))
				todo = append(todo, slices.Collect(maps.Keys(wordsIn(body)))...)
			}
		}
		out[f] = w
	}
	return out
}

// eachSetting calls f for every setting and group of settings that people see,
// with its property names and its words on the command line.
func eachSetting(f func(n *schema.Node, json, words []string)) {
	var walk func(n *schema.Node, json, words []string)
	walk = func(n *schema.Node, json, words []string) {
		for _, x := range n.Shown() {
			j, w := append(slices.Clone(json), x.JSON), append(slices.Clone(words), x.Name)
			if strings.Join(j, ".") == "central.shared.config" {
				continue // all settings once more
			}
			f(x, j, w)
			walk(x, j, w)
		}
	}
	walk(schema.Root, nil, nil)
}

// Each setting, and each choice of a setting, can be made in the web interface: a file that
// has to do with its part of the configuration names it.
func TestSettingsInTheWebInterface(t *testing.T) {
	texts := webTexts(t)
	about, property := map[string][]webText{}, map[string]string{}
	var all, missing []string
	eachSetting(func(n *schema.Node, json, words []string) {
		if n.Kind != schema.Leaf && n.Kind != schema.List {
			return
		}
		if about[json[0]] == nil {
			for _, w := range texts {
				if w.words[json[0]] {
					about[json[0]] = append(about[json[0]], w)
				}
			}
		}
		has := func(s string) bool {
			return slices.ContainsFunc(about[json[0]], func(w webText) bool { return w.settings[s] })
		}
		name := strings.Join(words, " ")
		all = append(all, name)
		property[name] = "the property " + json[len(json)-1]
		if !has(json[len(json)-1]) {
			missing = append(missing, name)
			return
		}
		for _, v := range n.Enum {
			all = append(all, name+" "+v)
			property[name+" "+v] = "the choice " + v + " of the property " + json[len(json)-1]
			if !has(v) && v != n.Default { // what it is without a choice has words of its own
				missing = append(missing, name+" "+v)
			}
		}
	})
	compare(t, "settings-in-the-web-interface", all, missing, func(x string) string {
		return "no page lets people set it. Add " + property[x] + " to the form of this feature in web/src"
	})
}

// guides are the pages of the documentation that people wrote.
func guides(t *testing.T) string {
	return joined(sources(t, "../../docs/*.md", "../../README.md"))
}

// Each setting has a description, which makes the page Settings, and each is in a guide.
func TestSettingsInTheDocumentation(t *testing.T) {
	text := guides(t)
	words := map[string]bool{}
	for _, w := range regexp.MustCompile(`[\w-]+`).FindAllString(text, -1) {
		words[w] = true
	}
	var all, missing []string
	eachSetting(func(n *schema.Node, json, path []string) {
		name := strings.Join(path, " ")
		all = append(all, name)
		found := words[n.Name]
		if len(path) == 1 { // a feature needs an example
			found = regexp.MustCompile(`(?:set|delete|move|show) ` + regexp.QuoteMeta(n.Name) + `\b`).MatchString(text)
		}
		if !found {
			missing = append(missing, name)
		}
		if n.Description == "" {
			t.Errorf("%s: it has no description in api/openapi.yaml, which the documentation shows", name)
		}
	})
	compare(t, "settings-in-the-documentation", all, missing, func(x string) string {
		if !strings.Contains(x, " ") {
			return "no guide in docs/ shows it. Add an example such as fw# set " + x + " ..."
		}
		return "no guide in docs/ mentions it. Write in the guide of this feature what " + x[strings.LastIndex(x, " ")+1:] + " does, or use it in an example"
	})
}

// spans are ways to ask for a period, which every report has.
var spans = []string{"hour", "day", "week", "month", "quarter", "year"}

// Each command is in a guide.
func TestCommandsInTheDocumentation(t *testing.T) {
	text := guides(t)
	var all, missing []string
	var walk func(prefix string, cs []command)
	walk = func(prefix string, cs []command) {
		for _, x := range cs {
			if x.word == "run" || slices.Contains(spans, x.word) {
				continue
			}
			name := prefix + x.word
			if x.help == "" {
				t.Errorf("%s: it has no help text, which the documentation shows", name)
			}
			all = append(all, name)
			if !regexp.MustCompile(regexp.QuoteMeta(name) + `(?:[^\w-]|$)`).MatchString(text) {
				missing = append(missing, name)
			}
			walk(name+" ", x.next)
		}
	}
	walk("", operational)
	walk("", configuration)
	slices.Sort(all)
	slices.Sort(missing)
	compare(t, "commands-in-the-documentation", slices.Compact(all), slices.Compact(missing), func(x string) string {
		return "no guide in docs/ mentions this command. Add an example such as fw> " + x
	})
}
