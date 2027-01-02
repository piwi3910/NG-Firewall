package objects

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func addressesOf(name string) ([]netip.Prefix, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("there is no interface %s now", name)
	}
	as, err := i.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// networks reads the contents of an interface object: the networks that its
// interfaces have now, or one device in each of the IPv6 ones.
func networks(a api.Address, addresses func(string) ([]netip.Prefix, error)) ([]ipset.Range, error) {
	host, one := model.HostPart(model.Str(a.HostPart))
	var rs []ipset.Range
	for _, n := range model.List(a.Interfaces) {
		ps, err := addresses(n)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			switch {
			case p.Addr().IsLinkLocalUnicast():
			case !one:
				rs = append(rs, ipset.FromPrefix(p))
			case p.Addr().Is6() && p.Bits() == 64:
				d := model.WithHostPart(p, host)
				rs = append(rs, ipset.Range{From: d, To: d})
			}
		}
	}
	return ipset.Merge(rs), nil
}
