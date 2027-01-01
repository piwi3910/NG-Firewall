package search

import (
	"slices"
	"strings"
	"testing"
)

func TestQuery(t *testing.T) {
	thing := map[string]string{"policy": "guest", "source": "192.168.1.10", "port": "443", "sent": "12000000", "site": "a, b", "user": ""}
	known := func(f string) bool { _, ok := thing[f]; return ok }
	for s, want := range map[string]bool{
		"":                                    true,
		"policy:guest":                        true,
		"policy:guest port:80":                false,
		"policy:guest port:80,443":            true,
		"port:80 or port:443":                 true,
		"port:80 OR policy:x":                 false,
		"port:80 or port:443 policy:x":        false, // and binds closer
		"(port:80 or port:443) policy:x":      false,
		"(port:80 or port:443) policy:guest":  true,
		"not port:80":                         true,
		"not (port:80 or port:443)":           false,
		"-(port:80 or policy:x)":              true,
		"-port:80,443":                        false,
		"policy:guest and not user:ann":       true,
		"not not policy:guest":                true,
		"source:10.0.0.0/8,192.168.1.0/24":    true,
		"port:>1000":                          false,
		"port:<1000 sent:>10MB":               true,
		`site:"a, b",c`:                       true,
		"site:a,c":                            false,
		`site:x,"a*"`:                         true,
		"user:none":                           true,
		"user:ann,none":                       true,
		"guest":                               true,
		"gue(st":                              false,
		`"or"`:                                false, // the word, which is nowhere
		"policy:guest or":                     true,  // still typing
		"(policy:guest":                       true,
		"( or ) and":                          true,
		"policy:x or not":                     false,
		"not":                                 true,
		"unknown:guest":                       false,
		"name(1)":                             false,
		"(((((policy:guest)))))":              true,
		strings.Repeat("(", 999):              true,
		"policy:guest)":                       false,
		"(source:192.168.1.10) or (policy:x)": true,
	} {
		got := Parse(s, known).Match(func(x Term) bool {
			if x.Field != "" {
				return x.Is(thing[x.Field])
			}
			for _, v := range thing {
				if x.In(v) {
					return true
				}
			}
			return false
		})
		if got != want {
			t.Errorf("%q: got %v", s, got)
		}
	}
}

func TestCompare(t *testing.T) {
	l := []string{"", "b", "192.168.1.10", "A", "443", "192.168.1.9", "80"}
	slices.SortFunc(l, func(a, b string) int { return Compare(a, b, false) })
	if s := strings.Join(l, " "); s != "80 443 192.168.1.9 192.168.1.10 A b " {
		t.Error(s)
	}
	slices.SortFunc(l, func(a, b string) int { return Compare(a, b, true) })
	if s := strings.Join(l, " "); s != "b A 192.168.1.10 192.168.1.9 443 80 " {
		t.Error(s)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`-(a or "b c":d,e) not`)
	f.Fuzz(func(t *testing.T, s string) {
		Parse(s, func(string) bool { return true }).Match(func(x Term) bool { return x.Is("a") || x.In("b") })
	})
}
