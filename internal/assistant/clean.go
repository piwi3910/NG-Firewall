package assistant

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// Things that look like a secret, wherever they are.
var secretREs = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)\b(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|psk|(?:private|pre-?shared)[ _-]?key)\\?["']?\s*[=:]\s*\\?["']?[^\s"',;&\\]{3,}`),
	regexp.MustCompile(`://[^/\s:@"]+:[^/\s@"]+@`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`),
}

// cleaner hides secrets in text that leaves the firewall.
type cleaner struct{ known *strings.Replacer }

// secretName fits the names of values that are secret, whatever they are.
var secretName = regexp.MustCompile(`(?i)(pass(word|wd|phrase)?|pwd|secret|token|api[ _-]?key|psk|(private|pre-?shared)[ _-]?key)$`)

// newCleaner knows the secrets stored in cs, whatever text they turn up in.
func newCleaner(cs ...model.Config) cleaner { return hide(secretsOf(cs...)) }

func secretsOf(cs ...model.Config) (found []string) {
	for _, c := range cs {
		b, err := json.Marshal(c)
		if err != nil {
			panic(err)
		}
		var t map[string]any
		if err := json.Unmarshal(b, &t); err != nil {
			panic(err)
		}
		_ = schema.Secrets(t, func(_ []string, v string) (string, error) {
			// Shorter ones would blank out ordinary words.
			if len(v) >= 4 {
				found = append(found, v)
				if q, err := json.Marshal(v); err == nil {
					found = append(found, string(q[1:len(q)-1]))
				}
			}
			return v, nil
		})
	}
	return found
}

func hide(found []string) cleaner {
	// The replacer takes the first that fits, so the longest must come first.
	slices.SortFunc(found, func(a, b string) int {
		if d := len(b) - len(a); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	var pairs []string
	for _, f := range slices.Compact(found) {
		pairs = append(pairs, f, model.SecretMask)
	}
	return cleaner{strings.NewReplacer(pairs...)}
}

func (c cleaner) clean(s string) string {
	s = c.known.Replace(s)
	for _, re := range secretREs {
		s = re.ReplaceAllString(s, model.SecretMask)
	}
	return s
}

// plain removes what could change how the rest of a text looks: terminal
// codes, and characters that are invisible or turn the direction of writing.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if hidden(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp)
}
