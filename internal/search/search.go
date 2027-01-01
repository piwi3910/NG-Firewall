// Package search is the language of every search in logs, reports and
// connections, such as (site:a.example,b.example or app:youtube) -device:tv.
package search

import (
	"cmp"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// None is what a search calls a field without a value.
const None = "none"

// comma stands for one inside of quotation marks, which does not separate values.
const comma = '\x00'

// Query is a search that was read. The zero value finds everything.
type Query struct {
	root  *node
	Terms []Term
}

// Term asks for one thing. With several words, one of them is enough.
type Term struct {
	N     int    // its place in Terms
	Field string // empty looks everywhere
	words []word
}

type word struct {
	text  string // in small letters
	net   netip.Prefix
	sign  byte // < or > compares with limit
	limit float64
}

type node struct {
	not  bool
	any  bool // one of kids is enough, otherwise all have to match
	kids []*node
	term int
}

type token struct {
	text   string
	quoted bool // has quotation marks, so it is never a sign or a word of the language
}

// split separates tokens. Brackets only count around words, as in (a or b), and
// not in the middle of one, as in name(1).
func split(s string) []token {
	var out []token
	var w strings.Builder
	quoted, some, marks := false, false, false
	depth, inner := 0, 0
	end := func() {
		if some {
			out = append(out, token{w.String(), marks})
		}
		w.Reset()
		some, marks, inner = false, false, 0
	}
	for _, r := range s {
		switch {
		case r == '"':
			quoted, some, marks = !quoted, true, true
		case quoted:
			if r == ',' {
				r = comma
			}
			w.WriteRune(r)
		case r == ' ' || r == '\t' || r == '\n':
			end()
		case r == '(' && (!some || w.String() == "-" && !marks):
			end()
			depth++
			out = append(out, token{text: "("})
		case r == ')' && inner == 0 && depth > 0:
			end()
			depth--
			out = append(out, token{text: ")"})
		default:
			if r == '(' {
				inner++
			} else if r == ')' && inner > 0 {
				inner--
			}
			w.WriteRune(r)
			some = true
		}
	}
	end()
	return out
}

type parser struct {
	in    []token
	known func(field string) bool
	out   Query
}

// Parse reads a search. Nothing is an error, because people see the result
// while they type: what is not finished counts as far as it goes. known says
// what can stand in front of a colon.
func Parse(s string, known func(field string) bool) Query {
	p := parser{in: split(strings.ToLower(s)), known: known}
	p.out.root = p.either()
	return p.out
}

func (p *parser) next(text string) bool {
	if len(p.in) > 0 && !p.in[0].quoted && p.in[0].text == text {
		p.in = p.in[1:]
		return true
	}
	return false
}

func (p *parser) either() *node {
	n := &node{any: true}
	for {
		if k := p.all(); k != nil {
			n.kids = append(n.kids, k)
		}
		if !p.next("or") {
			break
		}
	}
	if len(n.kids) == 0 {
		return nil
	}
	return n
}

func (p *parser) all() *node {
	n := &node{}
	for len(p.in) > 0 && (p.in[0].quoted || p.in[0].text != "or" && p.in[0].text != ")") {
		if p.next("and") {
			continue
		}
		if k := p.one(); k != nil {
			n.kids = append(n.kids, k)
		}
	}
	if len(n.kids) == 0 {
		return nil
	}
	return n
}

func (p *parser) one() *node {
	not := false
	for p.next("not") || len(p.in) > 1 && p.in[1].text == "(" && p.next("-") {
		not = !not
	}
	if len(p.in) == 0 || !p.in[0].quoted && (p.in[0].text == "or" || p.in[0].text == ")") {
		return nil
	}
	if p.next("(") {
		k := p.either()
		p.next(")")
		if k != nil {
			k = &node{not: not, kids: []*node{k}}
		}
		return k
	}
	w := p.in[0].text
	p.in = p.in[1:]
	if rest, ok := strings.CutPrefix(w, "-"); ok && rest != "" {
		not, w = !not, rest
	}
	t := Term{N: len(p.out.Terms)}
	// An IPv6 address also has colons, but does not begin with one of the names.
	if k, v, ok := strings.Cut(w, ":"); ok && v != "" && p.known(k) {
		t.Field = k
		whole := strings.ReplaceAll(v, string(comma), ",")
		for _, x := range strings.Split(v, ",") {
			if x = strings.ReplaceAll(x, string(comma), ","); x != "" {
				t.words = append(t.words, newWord(x))
			}
		}
		if len(t.words) != 1 {
			// A name can have a comma without quotation marks around it.
			t.words = append(t.words, word{text: whole})
		}
	} else if w != "" {
		t.words = []word{{text: strings.ReplaceAll(w, string(comma), ",")}}
	} else {
		return nil
	}
	p.out.Terms = append(p.out.Terms, t)
	return &node{not: not, term: t.N + 1}
}

func newWord(s string) word {
	w := word{text: s}
	if p, err := netip.ParsePrefix(s); err == nil {
		w.net = p.Masked()
	} else if a, err := netip.ParseAddr(s); err == nil {
		w.net = netip.PrefixFrom(a, a.BitLen())
	} else if s[0] == '<' || s[0] == '>' {
		if n, ok := number(s[1:]); ok {
			w.sign, w.limit = s[0], n
		}
	}
	return w
}

var units = map[string]float64{"": 1, "b": 1, "k": 1e3, "kb": 1e3, "m": 1e6, "mb": 1e6, "g": 1e9, "gb": 1e9, "t": 1e12, "tb": 1e12}

func number(s string) (float64, bool) {
	i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	unit := ""
	if i >= 0 {
		s, unit = s[:i], s[i:]
	}
	u, known := units[unit]
	n, err := strconv.ParseFloat(s, 64)
	return n * u, err == nil && known && !math.IsInf(n, 0)
}

// Match reports whether something is found. is says whether one term fits it.
func (q Query) Match(is func(t Term) bool) bool { return q.root == nil || q.match(q.root, is) }

func (q Query) match(n *node, is func(t Term) bool) bool {
	yes := false
	switch k := func(k *node) bool { return q.match(k, is) }; {
	case n.term > 0:
		yes = is(q.Terms[n.term-1])
	case n.any:
		yes = slices.ContainsFunc(n.kids, k)
	default:
		yes = !slices.ContainsFunc(n.kids, func(x *node) bool { return !k(x) })
	}
	return yes != n.not
}

// Is reports whether a value of the field is what the term asks for.
func (t Term) Is(v string) bool {
	v = strings.ToLower(v)
	return slices.ContainsFunc(t.words, func(w word) bool {
		if v == "" {
			return w.text == None
		}
		if w.text == v {
			return true
		}
		if w.net.IsValid() {
			a, err := netip.ParseAddr(v)
			return err == nil && w.net.Contains(a)
		}
		if w.sign != 0 {
			n, err := strconv.ParseFloat(v, 64)
			return err == nil && (w.sign == '<' && n < w.limit || w.sign == '>' && n > w.limit)
		}
		head, ok := strings.CutSuffix(w.text, "*")
		return ok && strings.HasPrefix(v, head)
	})
}

// In reports whether the word of a term without a field is somewhere in a text.
func (t Term) In(text string) bool { return strings.Contains(strings.ToLower(text), t.words[0].text) }

// Order reads how to sort: a field, with a minus in front for the largest first.
func Order(s string) (field string, down bool) {
	field, down = strings.CutPrefix(s, "-")
	return field, down
}

// Compare sorts values the way people expect: addresses and numbers by size,
// the rest by letters, and what is not known at the end, whatever the direction.
func Compare(a, b string, down bool) int {
	if a == "" || b == "" {
		return cmp.Compare(btoi(a == ""), btoi(b == ""))
	}
	n := compare(a, b)
	if down {
		return -n
	}
	return n
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// compare puts numbers before addresses and those before names, so that the
// order is the same wherever a list begins.
func compare(a, b string) int {
	ka, na, aa := kind(a)
	kb, nb, ab := kind(b)
	if ka != kb {
		return cmp.Compare(ka, kb)
	}
	switch ka {
	case 0:
		return cmp.Compare(na, nb)
	case 1:
		return aa.Compare(ab)
	}
	return cmp.Or(strings.Compare(strings.ToLower(a), strings.ToLower(b)), strings.Compare(a, b))
}

func kind(s string) (int, int64, netip.Addr) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return 0, n, netip.Addr{}
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return 1, 0, a
	}
	return 2, 0, netip.Addr{}
}
