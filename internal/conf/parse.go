package conf

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/piwi3910/NG-Firewall/internal/schema"
)

type token struct {
	text string
	word bool // a word, not one of { } [ ] ;
	line int
}

func tokens(s string) ([]token, error) {
	var out []token
	rs := []rune(s)
	line := 1
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case r == '\n':
			line++
			i++
		case unicode.IsSpace(r):
			i++
		case r == '#':
			for i < len(rs) && rs[i] != '\n' {
				i++
			}
		case strings.ContainsRune("{}[];", r):
			out = append(out, token{string(r), false, line})
			i++
		case r == '"':
			start := line
			var w strings.Builder
			for i++; ; i++ {
				if i >= len(rs) {
					return nil, fmt.Errorf("line %d: a quote is not closed", start)
				}
				if rs[i] == '"' {
					break
				}
				if rs[i] == '\\' && i+1 < len(rs) {
					i++
				}
				if rs[i] == '\n' {
					line++
				}
				w.WriteRune(rs[i])
			}
			i++
			out = append(out, token{w.String(), true, start})
		default:
			start := i
			for i < len(rs) && !unicode.IsSpace(rs[i]) && !strings.ContainsRune(`{}[];"#`, rs[i]) {
				i++
			}
			out = append(out, token{string(rs[start:i]), true, line})
		}
	}
	return out, nil
}

type parser struct {
	ts   []token
	line int
}

func (p *parser) next() token {
	if len(p.ts) == 0 {
		return token{line: p.line}
	}
	t := p.ts[0]
	p.ts, p.line = p.ts[1:], t.line
	return t
}

func (p *parser) fail(format string, args ...any) error {
	return fmt.Errorf("line %d: %s", max(p.line, 1), fmt.Sprintf(format, args...))
}

func (p *parser) want(sign string) error {
	if t := p.next(); t.word || t.text != sign {
		if t.text == "" && !t.word {
			return p.fail("%q is missing at the end", sign)
		}
		return p.fail("expected %q, found %q", sign, t.text)
	}
	return nil
}

func (p *parser) word(what string) (string, error) {
	t := p.next()
	if !t.word {
		return "", p.fail("%s is missing", what)
	}
	return t.text, nil
}

// Parse reads what Block writes. Text after # is a comment.
func Parse(s string) (Tree, error) {
	ts, err := tokens(s)
	if err != nil {
		return nil, err
	}
	p := &parser{ts: ts}
	t := Tree{}
	if err := p.block(schema.Root, t, false); err != nil {
		return nil, err
	}
	return t, nil
}

func (p *parser) block(n *schema.Node, at Tree, nested bool) error {
	seen := map[string]bool{}
	for {
		if len(p.ts) == 0 {
			if nested {
				return p.fail(`"}" is missing at the end`)
			}
			return nil
		}
		t := p.next()
		if !t.word {
			if nested && t.text == "}" {
				return nil
			}
			return p.fail("unexpected %q", t.text)
		}
		c, err := Child(n, t.text)
		if err != nil {
			return p.fail("%s", err)
		}
		if c.Kind != schema.Collection {
			if seen[c.JSON] {
				return p.fail("%s is there twice", c.Name)
			}
			seen[c.JSON] = true
		}
		switch c.Kind {
		case schema.Object:
			m := Tree{}
			at[c.JSON] = m
			if err := p.want("{"); err != nil {
				return err
			}
			if err := p.block(c, m, true); err != nil {
				return err
			}
		case schema.Collection:
			key, err := p.word("the name of " + c.Name)
			if err != nil {
				return err
			}
			if m, _ := Entry(c, at, key); m != nil {
				return p.fail("%s %q is there twice", c.Name, key)
			}
			m := add(c, at, key)
			if err := p.want("{"); err != nil {
				return err
			}
			if err := p.block(c, m, true); err != nil {
				return err
			}
		case schema.List:
			var words []string
			t := p.next()
			switch {
			case t.word:
				words = []string{t.text}
			case t.text == "[":
				for t = p.next(); t.word; t = p.next() {
					words = append(words, t.text)
				}
				if t.text != "]" {
					return p.fail(`%s: "]" is missing`, c.Name)
				}
			default:
				return p.fail("%s: give a value", c.Name)
			}
			list := []any{}
			for _, w := range words {
				v, err := value(c, w)
				if err != nil {
					return p.fail("%s", err)
				}
				list = append(list, v)
			}
			at[c.JSON] = list
			if err := p.want(";"); err != nil {
				return err
			}
		default:
			if c.Type == "boolean" && len(p.ts) > 0 && !p.ts[0].word {
				at[c.JSON] = true
			} else {
				w, err := p.word("the value of " + c.Name)
				if err != nil {
					return err
				}
				if at[c.JSON], err = value(c, w); err != nil {
					return p.fail("%s", err)
				}
			}
			if err := p.want(";"); err != nil {
				return err
			}
		}
	}
}

// Secrets changes every secret in t with f.
func Secrets(t Tree, f func(where, value string) (string, error)) error {
	return secrets(schema.Root, t, nil, f)
}

func secrets(n *schema.Node, at Tree, path []string, f func(where, value string) (string, error)) error {
	for _, c := range n.Children {
		switch v := at[c.JSON].(type) {
		case Tree:
			if err := secrets(c, v, append(path, c.Name), f); err != nil {
				return err
			}
		case []any:
			for _, e := range v {
				if m, ok := e.(Tree); ok {
					if err := secrets(c, m, append(path, c.Name, fmt.Sprint(m[c.Key])), f); err != nil {
						return err
					}
				}
			}
		case string:
			if c.Secret && v != "" {
				s, err := f(strings.Join(append(path, c.Name), " "), v)
				if err != nil {
					return err
				}
				at[c.JSON] = s
			}
		}
	}
	return nil
}
