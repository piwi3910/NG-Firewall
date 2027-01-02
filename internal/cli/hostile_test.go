package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Values that mean something else in the files of nftables, systemd, pppd,
// dnsmasq and others.
var hostile = []string{`Zq"Zq`, `Zq;Zq}`, `Zq Zq #Zq`, `Zq\`, `/zq" zq;}`, `../../zq`, `zq.zq zq`}

// Whoever may change the configuration must not be able to write lines of
// their own into the files of the programs below, because those run as root.
// This puts hostile text into every setting that an example in the
// documentation uses. The check must refuse it, or the file must quote it.
func TestHostileValuesStayOutOfFiles(t *testing.T) {
	pages, _ := filepath.Glob("../../docs/*.md")
	seen := map[string]bool{}
	for _, page := range pages {
		x := examples(t, page)
		usual, _, err := problems(x)
		if err != nil {
			t.Fatalf("%s: %v", page, err)
		}
		values := map[string]string{}
		texts(x, "", values)
		for value, setting := range values {
			// Something that is wrong already would hide what the text does.
			if seen[setting] || wrong(usual, setting) {
				continue
			}
			seen[setting] = true
			for _, h := range hostile {
				now, c, err := problems(swap(x, value, h).(conf.Tree))
				if err != nil || slices.ContainsFunc(now, func(p string) bool { return !slices.Contains(usual, p) }) {
					continue
				}
				quoted := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(h) + `"`
				r := render.Render(c, objects.Contents{})
				files := map[string]string{"the rules": r.Ruleset(nil)}
				for name, f := range r.Files {
					files[name] = f.Content
				}
				for name, s := range files {
					if strings.Contains(name, h) {
						t.Errorf("%s = %s becomes part of the name of a file: %s", setting, h, name)
					}
					for line := range strings.Lines(s) {
						if strings.Contains(strings.ReplaceAll(line, quoted, ""), h) {
							t.Errorf("%s = %s reaches %s as it is: %s", setting, h, name, strings.TrimSpace(line))
						}
					}
				}
			}
		}
	}
	if len(seen) < 200 {
		t.Errorf("tried only %d settings", len(seen))
	}
}

// examples is the configuration that the examples of a page make together.
func examples(t *testing.T, page string) conf.Tree {
	b, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	x := tree(t)
	do(t, x, "set interface dsl type pppoe parent eth0 mode none username u password p")
	for line := range strings.Lines(string(b)) {
		if m := example.FindStringSubmatch(strings.TrimRight(line, "\n")); m != nil && m[1] == "#" {
			text, _, _ := strings.Cut(m[2], "   #")
			if ws, err := conf.Split(text); err == nil && ws[0] == "set" {
				_ = conf.Set(x, ws[1:]) // TestExamplesInTheDocumentation checks it
			}
		}
	}
	return x
}

func problems(x conf.Tree) ([]string, model.Config, error) {
	c, err := conf.FromTree(x)
	if err != nil {
		return nil, c, err
	}
	model.MakeSecrets(&c)
	var out []string
	for _, p := range model.Validate(model.Clone(c)) {
		out = append(out, fmt.Sprintf("%v: %s", p.Path, p.Message))
	}
	return out, c, nil
}

func wrong(problems []string, setting string) bool {
	return slices.ContainsFunc(problems, func(p string) bool {
		path, _, _ := strings.Cut(p, "]:")
		words := strings.Fields(strings.Trim(path, "["))
		for _, s := range strings.Fields(setting) {
			if !slices.Contains(words, s) {
				return false
			}
		}
		return true
	})
}

// texts finds every text in v with the setting it belongs to.
func texts(v any, setting string, out map[string]string) {
	switch v := v.(type) {
	case string:
		if v != "" {
			out[v] = setting
		}
	case []any:
		for _, e := range v {
			texts(e, setting, out)
		}
	case map[string]any:
		for k, e := range v {
			texts(e, setting+" "+k, out)
		}
	}
}

// swap replaces a text everywhere, so that what refers to a name still does.
func swap(v any, old, now string) any {
	switch v := v.(type) {
	case string:
		if v == old {
			return now
		}
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = swap(v[i], old, now)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, e := range v {
			out[k] = swap(e, old, now)
		}
		return out
	}
	return v
}
