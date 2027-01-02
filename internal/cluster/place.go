package cluster

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// protocol marks our routes in the kernel.
const protocol = "77"

// placement is what one member has on its interfaces.
type placement struct {
	addresses map[address]bool
	routes    map[string]string // the command after "ip", by what identifies the route
	serves    []string          // interfaces and single addresses, for people
}

type address struct{ Dev, Address string }

// link4 and link6 are the addresses of member i on the cable.
func link4(i int) netip.Addr {
	a := model.ClusterNet4.Addr()
	for range i + 1 {
		a = a.Next()
	}
	return a
}

func link6(i int) netip.Addr {
	a := model.ClusterNet6.Addr()
	for range i + 1 {
		a = a.Next()
	}
	return a
}

// near6 is the address of member i on every VLAN of the cable.
func near6(i int) string { return fmt.Sprintf("fe80::77:%d", i+1) }

// place works out what member self has when it serves the shares in holds.
// other is the member that serves the rest, or -1 when nobody does.
func place(p render.ClusterPlan, self int, holds []bool, other int) placement {
	out := placement{addresses: map[address]bool{}, routes: map[string]string{}, serves: []string{}}
	ifaces := map[string]render.ClusterInterface{}
	here := map[string][]netip.Prefix{}
	route := func(dst netip.Prefix, table int, metric *int, how string) {
		fam, id := "-4", dst.String()
		if dst.Addr().Is6() {
			fam = "-6"
		}
		if table != 0 {
			id += fmt.Sprintf(" table %d", table)
		}
		if metric != nil {
			id += fmt.Sprintf(" metric %d", *metric)
		}
		// The first of two routes counts, as it does in the kernel.
		if key := fam + " " + id; out.routes[key] == "" {
			out.routes[key] = fmt.Sprintf("route replace %s %s proto %s", id, how, protocol)
		}
	}
	across := func(dst netip.Prefix, i render.ClusterInterface, table int, metric *int) {
		if other < 0 || i.Table != 0 {
			return
		}
		src, via := link4(self), "via inet6 "+near6(other)
		if dst.Addr().Is6() {
			src, via = link6(self), "via "+near6(other)
		}
		route(dst, table, metric, fmt.Sprintf("%s dev %s src %s", via, render.ClusterDevice(i.Via), src))
	}
	for _, i := range p.Ifaces {
		ifaces[i.Name] = i
		if holds[i.Owner] {
			out.serves = append(out.serves, i.Name)
		}
		var there []netip.Prefix
		for _, a := range i.Addresses {
			n, err := netip.ParsePrefix(a.Address)
			if err != nil {
				continue
			}
			if !holds[a.Owner] {
				there = append(there, n.Masked())
				continue
			}
			out.addresses[address{i.Name, a.Address}] = true
			here[i.Name] = append(here[i.Name], n)
			if a.Owner != i.Owner {
				out.serves = append(out.serves, a.Address)
			}
		}
		for _, n := range there {
			if !slices.ContainsFunc(here[i.Name], func(h netip.Prefix) bool { return h.Masked() == n }) {
				across(n, i, 0, nil)
			}
		}
	}
	isHere := func(source string) bool {
		for _, l := range here {
			if slices.ContainsFunc(l, func(h netip.Prefix) bool { return h.Addr().String() == source }) {
				return true
			}
		}
		return false
	}
	for _, r := range p.Routes {
		dst, err := netip.ParsePrefix(r.Destination)
		if err != nil {
			continue
		}
		i := ifaces[r.Interface]
		gw, err := netip.ParseAddr(r.Gateway)
		switch {
		case r.Across:
			if !holds[i.Owner] {
				across(dst, i, r.Table, r.Metric)
			}
		case err != nil && holds[i.Owner]:
			how := "dev " + r.Interface
			if isHere(r.Source) {
				how += " src " + r.Source
			}
			route(dst, r.Table, r.Metric, how)
		case err == nil && slices.ContainsFunc(here[r.Interface], func(h netip.Prefix) bool { return h.Contains(gw) }):
			route(dst, r.Table, r.Metric, fmt.Sprintf("via %s dev %s", gw, r.Interface))
		default:
			across(dst, i, r.Table, r.Metric)
		}
	}
	// What a provider gives is not known here, so the other member knows better.
	for _, i := range p.Ifaces {
		if i.Outside && !holds[i.Owner] {
			for _, d := range []string{"0.0.0.0/0", "::/0"} {
				across(netip.MustParsePrefix(d), i, 0, model.Ptr(200_000+i.Via))
			}
		}
	}
	return out
}

// deleteRoute is the command that removes what a route command made.
func deleteRoute(key string) string {
	_, id, _ := strings.Cut(key, " ")
	return fmt.Sprintf("route del %s proto %s", id, protocol)
}

// commands lists what to run with "ip -batch" to come from old to next. An old
// address or route may be gone already, so every command may fail.
func commands(old, next placement) []string {
	var out []string
	add := func(s string) { out = append(out, s) }
	for _, k := range sorted(old.routes, cmp.Compare[string]) {
		if next.routes[k] == "" {
			add(deleteRoute(k))
		}
	}
	byText := func(a, b address) int { return cmp.Or(cmp.Compare(a.Dev, b.Dev), cmp.Compare(a.Address, b.Address)) }
	for _, a := range sorted(old.addresses, byText) {
		if !next.addresses[a] {
			add(fmt.Sprintf("addr del %s dev %s", a.Address, a.Dev))
		}
	}
	for _, a := range sorted(next.addresses, byText) {
		if !old.addresses[a] {
			add(addAddress(a))
		}
	}
	// Taking an address away also takes the routes that depend on it, so all of
	// them are written again.
	for _, k := range sorted(next.routes, cmp.Compare[string]) {
		add(next.routes[k])
	}
	return out
}

// givesUp reports whether next lacks an address of old.
func givesUp(old, next placement) bool {
	for a := range old.addresses {
		if !next.addresses[a] {
			return true
		}
	}
	return false
}

func addAddress(a address) string {
	p, err := netip.ParsePrefix(a.Address)
	switch {
	case err != nil:
		return ""
	case p.Addr().Is6():
		// Checking first whether another machine has it would take a second.
		return fmt.Sprintf("addr replace %s dev %s nodad", a.Address, a.Dev)
	case p.Bits() < 31:
		return fmt.Sprintf("addr replace %s brd + dev %s", a.Address, a.Dev)
	}
	return fmt.Sprintf("addr replace %s dev %s", a.Address, a.Dev)
}

func sorted[K comparable, V any](m map[K]V, by func(a, b K) int) []K {
	var out []K
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, by)
	return out
}

// compare looks at the interfaces and lists the addresses of want that are
// gone, such as after another program set an interface up again, and those that
// are there although this member does not serve them.
func compare(p render.ClusterPlan, want placement) (lost, extra []address) {
	for _, i := range p.Ifaces {
		if len(i.Addresses) == 0 {
			continue
		}
		dev, err := net.InterfaceByName(i.Name)
		if err != nil {
			continue // nothing to repair yet
		}
		have := map[string]bool{}
		as, err := dev.Addrs()
		if err != nil {
			continue
		}
		for _, x := range as {
			have[x.String()] = true
		}
		for _, x := range i.Addresses {
			n, err := netip.ParsePrefix(x.Address)
			if err != nil {
				continue
			}
			a := address{i.Name, x.Address}
			switch there := have[n.String()]; {
			case want.addresses[a] && !there:
				lost = append(lost, a)
			case !want.addresses[a] && there:
				extra = append(extra, a)
			}
		}
	}
	return lost, extra
}
