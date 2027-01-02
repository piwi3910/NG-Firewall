package compose

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The forms that YAML allows for the same thing.

func part(o object, name string) object { x, _ := o[name].(object); return x }

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// text1 is a single value as text.
func text1(v any) string {
	switch v := v.(type) {
	case nil, object, []any:
		return ""
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

// strs is a list, or a single value in place of one.
func strs(v any) []string {
	l, ok := v.([]any)
	if !ok {
		if s := text1(v); s != "" {
			return []string{s}
		}
		return nil
	}
	var out []string
	for _, x := range l {
		out = append(out, text1(x))
	}
	return out
}

func yes(v any) bool { b, err := strconv.ParseBool(text1(v)); return err == nil && b }

func number(v any) (int, bool) { n, err := strconv.Atoi(text1(v)); return n, err == nil }

// some reports whether v says anything.
func some(v any) bool {
	switch v := v.(type) {
	case object:
		return len(v) > 0
	case []any:
		return len(v) > 0
	default:
		return text1(v) != ""
	}
}

type pair struct {
	Name, Value string
	none        bool // it has no value
}

// pairs reads a map, or a list of NAME=value with one of the separators.
func pairs(v any, separators ...string) []pair {
	var out []pair
	if m, ok := v.(object); ok {
		for _, n := range keys(m) {
			l := strs(m[n])
			if len(l) == 0 {
				l = []string{""}
			}
			for _, x := range l {
				out = append(out, pair{n, x, m[n] == nil})
			}
		}
		return out
	}
	for _, s := range strs(v) {
		p := pair{Name: s, none: true}
		for _, c := range separators {
			if a, b, ok := strings.Cut(s, c); ok {
				p = pair{Name: a, Value: b}
				break
			}
		}
		out = append(out, p)
	}
	return out
}

// words reads a command, which is a list or a line as for a shell.
func (r *reader) words(service, what string, v any) []string {
	if l, ok := v.([]any); ok {
		return strs(l)
	}
	out, err := split(text1(v))
	if err != nil {
		r.problem("%s: %s: %s", service, what, err)
	}
	return out
}

func split(s string) ([]string, error) {
	var out []string
	var b strings.Builder
	in, quote, escaped := false, rune(0), false
	for _, c := range s {
		switch {
		case escaped:
			if quote == '"' && !strings.ContainsRune("\"\\$`\n", c) {
				b.WriteByte('\\')
			}
			if c != '\n' {
				b.WriteRune(c)
			}
			escaped = false
		case c == '\\' && quote != '\'':
			escaped, in = true, true
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b.WriteRune(c)
			}
		case c == '"' || c == '\'':
			quote, in = c, true
		case strings.ContainsRune(" \t\r\n", c):
			if in {
				out = append(out, b.String())
				b.Reset()
				in = false
			}
		default:
			b.WriteRune(c)
			in = true
		}
	}
	if quote != 0 || escaped {
		return nil, fmt.Errorf("a quote in %q has no end", s)
	}
	if in {
		out = append(out, b.String())
	}
	return out, nil
}

// variables reads the lines of a file such as .env.
func (r *reader) variables(text, name string) []Variable {
	var out []Variable
	local := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		n, v, ok := strings.Cut(strings.TrimPrefix(l, "export "), "=")
		n, v = strings.TrimSpace(n), strings.TrimSpace(v)
		if n == "" || strings.ContainsAny(n, " \t") {
			r.problem("%s: line %d is not NAME=value", name, i+1)
			continue
		}
		if !ok {
			continue
		}
		quote := ""
		if v != "" && strings.ContainsAny(v[:1], `"'`) {
			quote = v[:1]
			for v = v[1:]; ending(v, quote) < 0 && i+1 < len(lines); {
				i++
				v += "\n" + lines[i]
			}
			at := ending(v, quote)
			if at < 0 {
				r.problem("%s: the quote after %s has no end", name, n)
				continue
			}
			v = v[:at]
		} else if at := strings.Index(" "+v, " #"); at >= 0 {
			v = strings.TrimSpace((" " + v)[:at])
		}
		if quote == `"` {
			v = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`, `\\`, `\`).Replace(v)
		}
		if quote != "'" {
			v = r.expand(v, func(k string) (string, bool) {
				if s, ok := local[k]; ok {
					return s, true
				}
				s, ok := r.values[k]
				return s, ok
			})
		}
		local[n] = v
		out = append(out, Variable{n, v})
	}
	return out
}

// ending finds the quote that ends s.
func ending(s, quote string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && quote == `"` {
			i++
		} else if s[i] == quote[0] {
			return i
		}
	}
	return -1
}

// fill puts the variables into all values of v.
func (r *reader) fill(v any) any {
	switch v := v.(type) {
	case string:
		return r.expand(v, func(k string) (string, bool) { s, ok := r.values[k]; return s, ok })
	case object:
		for n, x := range v {
			v[n] = r.fill(x)
		}
	case map[any]any: // has keys such as 80
		out := object{}
		for n, x := range v {
			out[fmt.Sprint(n)] = r.fill(x)
		}
		return out
	case []any:
		for n, x := range v {
			v[n] = r.fill(x)
		}
	}
	return v
}

func nameByte(c byte, first bool) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && c >= '0' && c <= '9'
}

// expand replaces $NAME, ${NAME}, ${NAME:-other}, ${NAME:?message} and ${NAME:+other}.
func (r *reader) expand(s string, value func(string) (string, bool)) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		at := i + 1
		braces := s[at] == '{'
		if braces {
			at++
		}
		end := at
		for end < len(s) && nameByte(s[end], end == at) {
			end++
		}
		switch name := s[at:end]; {
		case s[i+1] == '$':
			b.WriteByte('$')
			i++
		case name == "" && !braces:
			b.WriteByte('$')
		case !braces:
			b.WriteString(r.known(name, value))
			i = end - 1
		default:
			stop, depth := end, 1
			for ; stop < len(s); stop++ {
				if s[stop] == '}' {
					if depth--; depth == 0 {
						break
					}
				} else if s[stop] == '{' && s[stop-1] == '$' {
					depth++
				}
			}
			if name == "" || stop == len(s) {
				r.problem("%q is not a variable, such as ${NAME}", s[i:])
				return s
			}
			b.WriteString(r.choose(name, s[end:stop], value))
			i = stop
		}
	}
	return b.String()
}

func (r *reader) known(name string, value func(string) (string, bool)) string {
	v, ok := value(name)
	if !ok {
		r.tell("The variable %s has no value, so it is empty.", name)
	}
	return v
}

// choose reads what follows the name of a variable in braces.
func (r *reader) choose(name, rest string, value func(string) (string, bool)) string {
	v, ok := value(name)
	if after, colon := strings.CutPrefix(rest, ":"); colon {
		rest, ok = after, ok && v != ""
	}
	if rest == "" {
		return r.known(name, value)
	}
	other := rest[1:]
	switch rest[0] {
	case '-':
		if !ok {
			return r.expand(other, value)
		}
		return v
	case '+':
		if !ok {
			return ""
		}
		return r.expand(other, value)
	case '?':
		if !ok {
			more := ""
			if other != "" {
				more = ": " + r.expand(other, value)
			}
			r.problem("Give the variable %s a value%s", name, more)
		}
		return v
	}
	r.problem("${%s%s} is not possible. Use ${%s} or ${%s:-other}", name, rest, name, name)
	return ""
}
