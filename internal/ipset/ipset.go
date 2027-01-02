// Package ipset works with sets of IP address ranges.
package ipset

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Range is an inclusive range of addresses of one family.
type Range struct{ From, To netip.Addr }

// Parse reads a host, a network in CIDR form, or a range written as from-to.
func Parse(s string) (Range, error) {
	s = strings.TrimSpace(s)
	if from, to, ok := strings.Cut(s, "-"); ok {
		a, err1 := parseAddr(from)
		b, err2 := parseAddr(to)
		if err1 != nil || err2 != nil {
			return Range{}, fmt.Errorf("%q is not an address range", s)
		}
		if a.Is4() != b.Is4() || b.Less(a) {
			return Range{}, fmt.Errorf("%q does not run from a lower to a higher address", s)
		}
		return Range{a, b}, nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4In6() {
			return Range{}, fmt.Errorf("%q is not a network", s)
		}
		return FromPrefix(p), nil
	}
	a, err := parseAddr(s)
	if err != nil {
		return Range{}, fmt.Errorf("%q is not an address, network or range", s)
	}
	return Range{a, a}, nil
}

func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return a, err
	}
	if a.Zone() != "" || a.Is4In6() {
		return a, fmt.Errorf("unsupported address %q", s)
	}
	return a, nil
}

// FromPrefix returns the range a network covers.
func FromPrefix(p netip.Prefix) Range {
	p = p.Masked()
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	last, _ := netip.AddrFromSlice(b)
	return Range{p.Addr(), last}
}

// Merge sorts ranges and joins those that overlap or touch.
func Merge(in []Range) []Range {
	rs := slices.Clone(in)
	slices.SortFunc(rs, func(a, b Range) int { return a.From.Compare(b.From) })
	var out []Range
	for _, r := range rs {
		if n := len(out); n > 0 && out[n-1].From.Is4() == r.From.Is4() {
			last := &out[n-1]
			next := last.To.Next()
			if !next.IsValid() || r.From.Compare(next) <= 0 {
				if last.To.Less(r.To) {
					last.To = r.To
				}
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// Subtract returns the parts of a that are not in b.
func Subtract(a, b []Range) []Range {
	cut := Merge(b)
	var out []Range
	for _, r := range Merge(a) {
		alive := true
		for _, c := range Overlapping(cut, r) {
			if r.From.Less(c.From) {
				out = append(out, Range{r.From, c.From.Prev()})
			}
			if !c.To.Less(r.To) {
				alive = false
				break
			}
			r.From = c.To.Next()
		}
		if alive {
			out = append(out, r)
		}
	}
	return out
}

// Overlapping returns the part of merged ranges that has addresses of r.
func Overlapping(merged []Range, r Range) []Range {
	from := sort.Search(len(merged), func(i int) bool { return !merged[i].To.Less(r.From) })
	to := from + sort.Search(len(merged)-from, func(i int) bool { return r.To.Less(merged[from+i].From) })
	return merged[from:to]
}

// Contains says whether a is in merged ranges.
func Contains(merged []Range, a netip.Addr) bool {
	i, found := slices.BinarySearchFunc(merged, a, func(r Range, a netip.Addr) int { return r.From.Compare(a) })
	return found || i > 0 && merged[i-1].From.Is4() == a.Is4() && !merged[i-1].To.Less(a)
}

// Family returns only the IPv4 or only the IPv6 ranges.
func Family(in []Range, v4 bool) []Range {
	var out []Range
	for _, r := range in {
		if r.From.Is4() == v4 {
			out = append(out, r)
		}
	}
	return out
}

// Prefixes splits a range into the fewest networks that cover it exactly.
func (r Range) Prefixes() []netip.Prefix {
	var out []netip.Prefix
	from := r.From
	for {
		bits := from.BitLen()
		for bits > 0 {
			p := netip.PrefixFrom(from, bits-1)
			if p.Masked().Addr() != from || r.To.Less(FromPrefix(p).To) {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(from, bits)
		out = append(out, p)
		last := FromPrefix(p).To
		if last == r.To {
			return out
		}
		from = last.Next()
	}
}

// String writes a single address, a network, or from-to.
func (r Range) String() string {
	if r.From == r.To {
		return r.From.String()
	}
	if p := r.Prefixes(); len(p) == 1 {
		return p[0].String()
	}
	return r.From.String() + "-" + r.To.String()
}
