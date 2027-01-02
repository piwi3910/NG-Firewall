package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/inuse"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipam"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) live(ctx context.Context) ipam.Live {
	l, _ := leases() // without them, the devices on the network still count
	return ipam.Live{Leases: l, Seen: hardware(ctx)}
}

// asked is live with what devices say when they are asked, on the networks of c.
func (s *Server) asked(ctx context.Context, c model.Config) ipam.Live {
	l := s.live(ctx)
	for a, mac := range s.inUse.Networks(ctx, ipam.Interfaces(c, addressesOf)) {
		l.Seen[a.String()] = mac
	}
	return l
}

// AddressUses lists the addresses that this firewall uses or hands out, now and
// once the draft is committed.
func (s *Server) AddressUses(ctx context.Context) []api.AddressUse {
	return s.uses(s.asked(ctx, model.Effective(s.engine.RawDraft())))
}

func (s *Server) uses(l ipam.Live) []api.AddressUse {
	return ipam.Join(ipam.Own(model.Effective(s.engine.RawDraft()), l), ipam.Own(s.engine.Effective(), ipam.Live{}))
}

// plan puts together the address plan of the draft with own, the uses of this
// firewall, and those of the firewalls that it manages.
func (s *Server) plan(ctx context.Context, c model.Config, own []api.AddressUse, fresh bool) (*ipam.Plan, map[string]string) {
	var missing map[string]string
	managed := map[string]bool{}
	if s.Central != nil {
		var others []api.AddressUse
		others, missing = s.Central.AddressUses(ctx, fresh)
		own = ipam.Join(own, others)
		for _, p := range s.Central.Status().Managed {
			if len(p) == 2 && p[0] == "subnets" {
				managed[p[1]] = true
			}
		}
	}
	return ipam.New(c, own, func(n string) bool { return managed[n] }), missing
}

func (s *Server) GetAddressPlan(ctx context.Context, _ api.GetAddressPlanRequestObject) (api.GetAddressPlanResponseObject, error) {
	c := model.Effective(s.engine.RawDraft())
	if len(model.List(c.Subnets)) == 0 {
		return api.GetAddressPlan200JSONResponse{Subnets: []api.SubnetStatus{}, Warnings: []string{}}, nil
	}
	p, missing := s.plan(ctx, c, ipam.Own(c, s.live(ctx)), false)
	out := p.Status()
	for _, w := range missing {
		out.Warnings = append(out.Warnings, w)
	}
	slices.Sort(out.Warnings[len(out.Warnings)-len(missing):])
	return api.GetAddressPlan200JSONResponse(out), nil
}

// addressesOf returns the addresses that an interface has now.
func addressesOf(name string) []netip.Prefix {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	as, _ := i.Addrs()
	var out []netip.Prefix
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) GetNetworks(ctx context.Context, r api.GetNetworksRequestObject) (api.GetNetworksResponseObject, error) {
	c := model.Effective(s.engine.RawDraft())
	own, learned := ipam.WithNetworks(c, addressesOf)
	var l ipam.Live
	if model.Bool(r.Params.Ask) {
		l = s.asked(ctx, c)
	} else {
		l = s.live(ctx)
	}
	p, _ := s.plan(ctx, own, s.uses(l), false)
	out := api.GetNetworks200JSONResponse{Networks: p.Networks(learned)}
	live := func(name string) ([]netip.Addr, error) {
		var as []netip.Addr
		for _, a := range addressesOf(name) {
			as = append(as, a.Addr())
		}
		return as, nil
	}
	if n, ok := engine.FreeNetwork(own, live); ok {
		out.Unused = model.Ptr(n.String())
	}
	return out, nil
}

// deviceAt returns the hardware address of the device that has a on iface.
func (s *Server) deviceAt(ctx context.Context, iface string, a netip.Addr) string {
	return s.inUse.Around(ctx, iface, a)[a]
}

// GetAddressUser asks the network who has an address.
func (s *Server) GetAddressUser(ctx context.Context, r api.GetAddressUserRequestObject) (api.GetAddressUserResponseObject, error) {
	a, err := netip.ParseAddr(r.Params.Address)
	if err != nil || !a.Is4() {
		return nil, fail(http.StatusUnprocessableEntity, "%q is not an IPv4 address", r.Params.Address)
	}
	out := api.GetAddressUser200JSONResponse{}
	var at []string
	if x := model.Str(r.Params.Interface); x != "" {
		at = []string{x} // also when the draft does not have its new network yet
	} else {
		for iface, nets := range ipam.Interfaces(model.Effective(s.engine.RawDraft()), addressesOf) {
			if slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(a) }) {
				at = append(at, iface)
			}
		}
	}
	for _, iface := range at {
		if mac := s.deviceAt(ctx, iface, a); mac != "" {
			out.Mac, out.Interface = &mac, &iface
		}
	}
	if out.Mac != nil {
		c := s.engine.Effective()
		for _, d := range devices(c, s.Discovery.List(), nil) {
			if model.Str(d.Mac) == *out.Mac {
				out.Name = d.Name
			}
		}
	}
	return out, nil
}

// free calls find, which looks in uses, until no device on the networks of c has
// what it found.
func (s *Server) free(ctx context.Context, c model.Config, uses []api.AddressUse, find func(uses []api.AddressUse) (string, error)) (string, error) {
	nets, vrfOf := ipam.Interfaces(c, addressesOf), model.VrfOf(c)
	taken := map[netip.Addr]bool{}
	for {
		found, err := find(uses)
		if err != nil {
			return "", err
		}
		r, err := ipset.Parse(found)
		if err != nil {
			return "", err
		}
		before := len(taken)
		for iface, l := range nets {
			for _, n := range l {
				in := ipset.FromPrefix(n.Masked())
				if r.To.Less(in.From) || in.To.Less(r.From) {
					continue
				}
				// Of a large range, its beginning says enough.
				for _, a := range inuse.Blocks(r, 4) {
					for x, mac := range s.inUse.Around(ctx, iface, a) {
						if !x.Less(r.From) && !r.To.Less(x) && !taken[x] {
							taken[x] = true
							uses = append(uses, api.AddressUse{Address: x.String(), Kind: api.AddressUseKindSeen, Name: mac, Mac: &mac, Vrf: model.Ptr(vrfOf[iface])})
						}
					}
				}
			}
		}
		if len(taken) == before {
			return found, nil
		}
	}
}

func (s *Server) FindFreeAddress(ctx context.Context, r api.FindFreeAddressRequestObject) (api.FindFreeAddressResponseObject, error) {
	b := r.Body
	if b.PrefixLength != nil && b.Count != nil {
		return nil, fail(http.StatusUnprocessableEntity, "Ask for a network or for a number of addresses, not both")
	}
	count, err := between("count", b.Count, 1, 65536, 1)
	if err != nil {
		return nil, err
	}
	c := model.Effective(s.engine.RawDraft())
	out := api.FreeAddress{Warnings: []string{}}
	var p *ipam.Plan
	var missing map[string]string
	fresh := true // the other firewalls are asked once
	out.Address, err = s.free(ctx, c, s.AddressUses(ctx), func(uses []api.AddressUse) (string, error) {
		p, missing = s.plan(ctx, c, uses, fresh)
		fresh = false
		if b.PrefixLength != nil {
			return p.FreeNetwork(b.Subnet, *b.PrefixLength)
		}
		return p.Free(b.Subnet, count)
	})
	var unknown ipam.ErrUnknown
	if errors.As(err, &unknown) {
		return nil, fail(http.StatusNotFound, "%s", sentence(err.Error()))
	} else if err != nil {
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	users := p.Users(b.Subnet)
	for name, w := range missing {
		if len(users) == 0 || slices.Contains(users, name) || name == "" {
			out.Warnings = append(out.Warnings, w)
		}
	}
	slices.Sort(out.Warnings)
	return api.FindFreeAddress200JSONResponse(out), nil
}
