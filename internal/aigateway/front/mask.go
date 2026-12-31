package front

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// Kinds of personal data that a profile can keep from the services.
const (
	Emails   = "emails"
	Cards    = "cards"
	Accounts = "accounts"
	Keys     = "keys"
)

type pattern struct {
	kind, label string
	re          *regexp.Regexp
	ok          func(string) bool // nothing means that a match is enough
}

// The order matters: a key can contain what looks like something else.
var patterns = []pattern{
	{Keys, "key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`), nil},
	{Keys, "key", regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|A(?:KIA|SIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|hf_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`), nil},
	{Emails, "email", regexp.MustCompile(`[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}`), func(s string) bool { return !strings.HasPrefix(s, "git@") }}, // the address of a repository
	{Accounts, "account", regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b`), iban},
	{Cards, "card", regexp.MustCompile(`\b[2-6][0-9]{3}(?:[ -]?[0-9]{4}){2}[ -]?[0-9]{1,7}\b|\b3[47][0-9]{2}[ -]?[0-9]{6}[ -]?[0-9]{5}\b`), card},
}

// card reports whether s has the check digit of a payment card.
func card(s string) bool {
	sum, n := 0, 0
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		d := int(s[i] - '0')
		if n%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		n++
	}
	return n >= 13 && n <= 19 && sum%10 == 0
}

// iban reports whether s has the check digits of an international account number.
func iban(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	var digits strings.Builder
	for _, c := range s[4:] + s[:4] {
		if c >= 'A' {
			fmt.Fprint(&digits, c-'A'+10)
		} else {
			digits.WriteRune(c)
		}
	}
	n, ok := new(big.Int).SetString(digits.String(), 10)
	return ok && new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

// left are the settings that a service checks a signature of, or that it alone
// can read. A model wrote them from what was already masked.
var left = map[string]bool{"thinking": true, "signature": true, "encrypted_content": true}

// masker replaces personal data in one request. The same value always gets the
// same name, so that the model can tell two people apart. A program sends a
// conversation from its start each time, so the names stay the same in it.
type masker struct {
	kinds map[string]bool
	names map[string]string
	count map[string]int
}

func (m *masker) text(s string) string {
	for _, p := range patterns {
		if !m.kinds[p.kind] {
			continue
		}
		s = p.re.ReplaceAllStringFunc(s, func(x string) string {
			// A word behind it can look like a part of it.
			rest := ""
			for p.ok != nil && !p.ok(x) {
				at := strings.LastIndexByte(x, ' ')
				if at < 0 {
					return x + rest
				}
				x, rest = x[:at], x[at:]+rest
			}
			id := p.kind + "\n" + x
			if m.names[id] == "" {
				m.count[p.label]++
				m.names[id] = fmt.Sprintf("[%s %d]", p.label, m.count[p.label])
			}
			return m.names[id] + rest
		})
	}
	return s
}

var errNotJSON = errors.New("the request is not valid JSON")

// Mask replaces personal data of the kinds in all texts of a JSON document.
// Everything else stays byte for byte, because services find what they already
// read in an earlier request by comparing it.
func Mask(b []byte, kinds []string) ([]byte, error) {
	if !json.Valid(b) {
		return nil, errNotJSON
	}
	m := &masker{kinds: map[string]bool{}, names: map[string]string{}, count: map[string]int{}}
	for _, k := range kinds {
		m.kinds[k] = true
	}
	out := make([]byte, 0, len(b))
	key := "" // of the value that comes next
	for i := 0; i < len(b); {
		if b[i] != '"' {
			// A list or object has values of its own.
			if b[i] == '{' || b[i] == '[' || b[i] == ',' {
				key = ""
			}
			out = append(out, b[i])
			i++
			continue
		}
		end := i + 1
		for b[end] != '"' {
			if b[end] == '\\' {
				end++
			}
			end++
		}
		end++
		raw := b[i:end]
		i = end
		if next := bytes.TrimLeft(b[i:min(len(b), i+64)], " \t\r\n"); len(next) > 0 && next[0] == ':' {
			_ = json.Unmarshal(raw, &key)
			out = append(out, raw...)
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, errNotJSON
		}
		// Pictures and files are long and have nothing to find in them.
		if left[key] || strings.HasPrefix(s, "data:") && strings.Contains(s[:min(len(s), 100)], ";base64,") {
			out = append(out, raw...)
			continue
		}
		masked := m.text(s)
		if masked == s {
			out = append(out, raw...)
			continue
		}
		var w bytes.Buffer
		e := json.NewEncoder(&w)
		e.SetEscapeHTML(false)
		if err := e.Encode(masked); err != nil {
			return nil, err
		}
		out = append(out, bytes.TrimSpace(w.Bytes())...)
	}
	return out, nil
}
