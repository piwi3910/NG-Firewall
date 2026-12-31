package server

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ipam"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func (s *Server) live(ctx context.Context) ipam.Live {
	l, _ := leases() // without them, the devices on the network still count
	return ipam.Live{Leases: l, Seen: hardware(ctx)}
}

// AddressUses lists the addresses that this firewall uses or hands out, now and
// once the draft is committed.
func (s *Server) AddressUses(ctx context.Context) []api.AddressUse {
	l := s.live(ctx)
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

func (s *Server) FindFreeAddress(ctx context.Context, r api.FindFreeAddressRequestObject) (api.FindFreeAddressResponseObject, error) {
	b := r.Body
	if b.PrefixLength != nil && b.Count != nil {
		return nil, fail(http.StatusUnprocessableEntity, "Ask for a network or for a number of addresses, not both")
	}
	count, err := between("count", b.Count, 1, 65536, 1)
	if err != nil {
		return nil, err
	}
	p, missing := s.plan(ctx, model.Effective(s.engine.RawDraft()), s.AddressUses(ctx), true)
	out := api.FreeAddress{Warnings: []string{}}
	if b.PrefixLength != nil {
		out.Address, err = p.FreeNetwork(b.Subnet, *b.PrefixLength)
	} else {
		out.Address, err = p.Free(b.Subnet, count)
	}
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
