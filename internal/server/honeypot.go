package server

import (
	"context"
	"net/netip"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decoy"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// UseHoneypot connects the honeypot to the network and to the address objects.
// Quarantine has to be there already, because it finds devices.
func (s *Server) UseHoneypot(m *decoy.Manager) {
	s.Honeypot = m
	m.Contents = s.engine.Contents
	m.Find = func(ctx context.Context, a netip.Addr) decoy.Place {
		p, err := s.Quarantine.Find(ctx, a)
		if err != nil {
			return decoy.Place{}
		}
		return decoy.Place{Interface: p.Interface, MAC: p.MAC}
	}
	m.Neighbours = func(ctx context.Context) (map[netip.Addr]string, error) {
		ns, err := s.Quarantine.Neighbours(ctx)
		out := map[netip.Addr]string{}
		for _, n := range ns {
			out[n.Addr] = n.MAC
		}
		return out, err
	}
	s.engine.Objects().Trapped = m.Senders
	m.Fresh = func() { s.engine.Objects().Again(api.AddressTypeHoneypot) }
}

func (s *Server) GetHoneypot(ctx context.Context, _ api.GetHoneypotRequestObject) (api.GetHoneypotResponseObject, error) {
	out := s.Honeypot.Status()
	if len(out.Senders) == 0 {
		return api.GetHoneypot200JSONResponse(out), nil
	}
	who := s.look(ctx, s.engine.Effective())
	for i := range out.Senders {
		x := &out.Senders[i]
		if name, _ := who.name(x.Address); name != "" {
			x.Name = &name
		}
		if z := who.zones[model.Str(x.Interface)]; z != "" {
			x.Zone = &z
		}
		_, in := s.Quarantine.Holds(x.Address)
		if x.Mac != nil && !in {
			_, in = s.Quarantine.Holds(*x.Mac)
		}
		x.Quarantined = &in
	}
	return api.GetHoneypot200JSONResponse(out), nil
}

func (s *Server) ForgetHoneypotSender(ctx context.Context, r api.ForgetHoneypotSenderRequestObject) (api.ForgetHoneypotSenderResponseObject, error) {
	from(ctx).detail = r.Sender
	if err := s.Honeypot.Forget(r.Sender); err != nil {
		return nil, fail(404, "%s", sentence(err.Error()))
	}
	return api.ForgetHoneypotSender204Response{}, nil
}
