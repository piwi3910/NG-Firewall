package model

import (
	_ "embed"
	"slices"
	"strings"
	"sync"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

//go:embed addresses.txt
var addressTable string

// KnownAddresses lists the address objects of addresses.txt. Like the known
// services they are nowhere in the configuration, so a new version of the
// firewall can bring more and correct those that are there.
var KnownAddresses = sync.OnceValue(func() []api.Address {
	var out []api.Address
	excepted := map[int]string{}
	for line := range strings.Lines(addressTable) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "|")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		a := api.Address{Name: f[0], Description: &f[1], Type: api.AddressTypeStatic}
		if members, ok := strings.CutPrefix(f[2], "group "); ok {
			a.Type, a.Members = api.AddressTypeGroup, Ptr(strings.Fields(members))
		} else {
			values, except, _ := strings.Cut(f[2], " except ")
			if except != "" {
				excepted[len(out)] = except
			}
			l := strings.Split(values, ",")
			for i := range l {
				l[i] = strings.TrimSpace(l[i])
			}
			a.Values = &l
		}
		out = append(out, a)
	}
	all := byName(out, func(a api.Address) string { return a.Name })
	for i, names := range excepted {
		// The table comes with the program, and a test reads all of it.
		rs, _ := fixed(all, out[i].Name)
		for _, n := range strings.Fields(names) {
			no, _ := fixed(all, n)
			rs = ipset.Subtract(rs, no)
		}
		var l []string
		for _, r := range rs {
			l = append(l, r.String())
		}
		out[i].Values = &l
	}
	return out
})

// knownAddress tells whether every firewall has an address object with this name.
func knownAddress(name string) bool {
	return slices.ContainsFunc(KnownAddresses(), func(a api.Address) bool { return a.Name == name })
}

// withKnown adds the known address objects to those in l, which has those of the
// address plan already. One in l with the same name takes the place of the known
// one, also in groups.
func withKnown(l []api.Address) []api.Address {
	own := map[string]bool{}
	for _, a := range l {
		own[a.Name] = true
	}
	l = slices.Clone(l)
	for _, a := range KnownAddresses() {
		if !own[a.Name] {
			l = append(l, a)
		}
	}
	return l
}

// KnownAddressesFor lists the known address objects that fit a setting: all where
// an object is named, and otherwise those that can stand for what is typed there.
func KnownAddressesFor(n *schema.Node) []api.Address {
	if n.Object == "" {
		return KnownAddresses()
	}
	all := byName(KnownAddresses(), func(a api.Address) string { return a.Name })
	var out []api.Address
	for _, a := range KnownAddresses() {
		if _, err := stands(all, n, a.Name); err == nil {
			out = append(out, a)
		}
	}
	return out
}
