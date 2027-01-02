package model

import (
	"net/netip"
	"regexp"
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

func TestKnownAddresses(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range KnownAddresses() {
		if seen[a.Name] || !regexp.MustCompile(`^[a-z][a-z0-9-]*$`).MatchString(a.Name) || Str(a.Description) == "" {
			t.Errorf("%+v", a)
		}
		seen[a.Name] = true
	}
	// The usual checks find wrong addresses and members.
	c := Effective(Config{})
	v := &checker{c: c}
	v.addresses(keys(v, "addresses", c.Addresses, func(a api.Address) string { return a.Name }, nameRE, nameRule), nil)
	if len(v.problems) > 0 || len(c.Addresses) != len(KnownAddresses()) {
		t.Error(len(c.Addresses), v.problems)
	}
	if n := len(Effective(c).Addresses); n != len(c.Addresses) {
		t.Errorf("a second time makes %d objects of %d", n, len(c.Addresses))
	}
}

func TestPublicAndPrivate(t *testing.T) {
	in := func(name, address string) bool {
		rs, err := fixed(objectsOf(Config{}), name)
		if err != nil {
			t.Fatal(err)
		}
		return ipset.Contains(rs, netip.MustParseAddr(address))
	}
	for _, a := range []string{"10.1.2.3", "172.31.255.255", "192.168.1.1", "fd12::1"} {
		if !in("private-networks", a) || !in("bogons", a) || in("public-networks", a) {
			t.Errorf("%s is not private", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "172.32.0.1", "192.169.0.1", "100.128.0.1", "223.255.255.255", "2606:4700:4700::1111"} {
		if in("private-networks", a) || in("bogons", a) || !in("public-networks", a) {
			t.Errorf("%s is not public", a)
		}
	}
	for _, a := range []string{"0.0.0.0", "100.64.0.1", "127.0.0.1", "169.254.169.254", "192.0.2.1", "224.0.0.251", "255.255.255.255", "::", "::1", "fe80::1", "ff02::fb", "2001:db8::1", "3fff::1"} {
		if in("private-networks", a) || !in("bogons", a) || in("public-networks", a) {
			t.Errorf("%s is not special", a)
		}
	}
}

func TestOwnAddressTakesThePlace(t *testing.T) {
	c := Config{
		Addresses: []api.Address{{Name: "private-10", Type: api.AddressTypeStatic, Values: &[]string{"10.9.0.0/16"}}},
		Subnets:   &[]api.Subnet{{Name: "multicast", Prefix: "10.1.0.0/16"}},
	}
	count := map[string]int{}
	for _, a := range Effective(c).Addresses {
		count[a.Name]++
		if a.Name == "private-10" && (*a.Values)[0] != "10.9.0.0/16" || a.Name == "multicast" && List(a.Values)[0] != "10.1.0.0/16" {
			t.Errorf("%+v", a)
		}
	}
	if count["private-10"] != 1 || count["multicast"] != 1 || len(c.Addresses) != 1 {
		t.Error(count, c.Addresses)
	}
}

func TestKnownAddressInPlaceOfTyped(t *testing.T) {
	var c Config
	c.Dns.Forwarders = []string{"quad9-dns"}
	if l := Effective(c).Dns.Forwarders; !slices.Equal(l, []string{"9.9.9.9", "149.112.112.112", "2620:fe::9", "2620:fe::fe"}) {
		t.Error(l)
	}
	names := func(n *schema.Node) (out []string) {
		for _, a := range KnownAddressesFor(n) {
			out = append(out, a.Name)
		}
		return out
	}
	if l := names(schema.Root.At("dns.forwarders")); !slices.Contains(l, "public-dns") || slices.Contains(l, "private-10") {
		t.Error(l)
	}
	if l := names(schema.Root.At("policies.sources")); len(l) != len(KnownAddresses()) {
		t.Error(l)
	}
}

func TestReplaceWithKnownAddress(t *testing.T) {
	c := Config{
		Addresses: []api.Address{{Name: "rfc1918", Type: api.AddressTypeStatic, Values: &[]string{"10.0.0.0/8"}}},
		Policies:  []api.Policy{{Name: "p", Sources: &[]string{"rfc1918"}}},
	}
	c, err := ReplaceEntry(c, "", "addresses", "rfc1918", "private-ipv4")
	if err != nil || len(c.Addresses) != 0 || (*c.Policies[0].Sources)[0] != "private-ipv4" {
		t.Error(err, c.Addresses, c.Policies)
	}
}
