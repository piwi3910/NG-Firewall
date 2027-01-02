package ips

import (
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Found is a signature that names what was searched for.
type Found struct {
	Source, Signature, Title, Category string
	// Action is empty when no engine looks for it.
	Action api.ThreatMatchAction
}

const maxFound = 50 // of each source

var messageRE = regexp.MustCompile(`[(;]\s*msg\s*:\s*"((?:[^"\\]|\\.)*)"`)

// Search finds the signatures with one of the texts in them, such as a domain.
// A text that goes on with more of a name or number does not count. searched is
// how many sources were there to read.
func (m *Manager) Search(texts ...string) (found []Found, searched int, err error) {
	m.mu.Lock()
	s, modes := m.settings, m.modes
	files := map[string]string{}
	if s.Sources != nil {
		for _, src := range *s.Sources {
			if d := m.sources[src.Name]; d != nil && d.Updated != nil && is(d, src) {
				files[src.Name] = m.path("source-" + src.Name)
			}
		}
	}
	m.mu.Unlock()
	if len(files) == 0 {
		return nil, 0, nil
	}
	exceptions := map[string]api.IpsExceptionAction{}
	for _, x := range model.List(s.Exceptions) {
		exceptions[x.Signature] = x.Action
	}
	categories := map[string]api.IpsCategoryAction{}
	for _, x := range model.List(s.Categories) {
		if x.Action != nil {
			categories[x.Name] = *x.Action
		}
	}
	for _, src := range *s.Sources {
		path, ok := files[src.Name]
		if !ok {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return found, searched, err
		}
		searched++
		n := 0
		err = sourceFile(b, func(name string, r io.Reader) error {
			return scan(r, func(line string) {
				if n >= maxFound || !names(line, texts) {
					return
				}
				x, ok := parseRule(line, map[string]int{})
				if !ok {
					return
				}
				n++
				f := Found{Source: src.Name, Signature: x.id, Title: "Signature " + x.id, Category: categoryOf(name, src.Name)}
				if t := messageRE.FindStringSubmatch(line); t != nil {
					f.Title = strings.ReplaceAll(t[1], `\`, "")
				}
				for _, mode := range modes {
					switch decide(x, mode, s, exceptions, categories[f.Category]) {
					case "drop":
						f.Action = api.ThreatMatchActionBlock
					case "alert":
						if f.Action == "" {
							f.Action = api.ThreatMatchActionAlert
						}
					}
				}
				found = append(found, f)
			})
		})
		if err != nil {
			return found, searched, err
		}
	}
	return found, searched, nil
}

func names(line string, texts []string) bool {
	part := func(c byte) bool {
		return c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	low := strings.ToLower(line)
	for _, t := range texts {
		for at := 0; ; {
			i := strings.Index(low[at:], t)
			if i < 0 {
				break
			}
			i += at
			end := i + len(t)
			before := i > 0 && part(low[i-1])
			// A dot can end a sentence, but not when more of the name follows.
			after := end < len(low) && (part(low[end]) || low[end] == '.' && end+1 < len(low) && part(low[end+1]))
			if !before && !after {
				return true
			}
			at = i + 1
		}
	}
	return false
}
