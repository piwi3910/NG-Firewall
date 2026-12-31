package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/diag"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/quarantine"
)

// UseQuarantine connects quarantine to the network.
func (s *Server) UseQuarantine(m *quarantine.Manager) {
	s.Quarantine = m
	m.Contents = s.engine.Contents
	m.Neighbours = func(ctx context.Context) ([]quarantine.Neighbour, error) {
		seen, err := neighbours(ctx)
		var out []quarantine.Neighbour
		for _, n := range seen {
			mac, bad := net.ParseMAC(n.Lladdr)
			addr, wrong := netip.ParseAddr(n.Dst)
			if bad == nil && wrong == nil && len(mac) == 6 && !slices.Contains(n.State, "FAILED") {
				out = append(out, quarantine.Neighbour{Addr: addr, Interface: n.Dev, MAC: mac.String()})
			}
		}
		return out, err
	}
	m.Find = func(ctx context.Context, a netip.Addr) (quarantine.Place, error) {
		ns, err := m.Neighbours(ctx)
		if err != nil {
			return quarantine.Place{}, err
		}
		i := slices.IndexFunc(ns, func(n quarantine.Neighbour) bool { return n.Addr == a })
		if i >= 0 {
			return quarantine.Place{Interface: ns[i].Interface, MAC: ns[i].MAC, Gateway: gateways(ctx)[a]}, nil
		}
		hop, err := diag.Route(ctx, a, "")
		return quarantine.Place{Interface: hop.Interface, Outside: hop.Default, Own: hop.Local}, err
	}
}

// gateways lists the routers that routes lead through.
func gateways(ctx context.Context) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	add := func(s string) {
		if a, err := netip.ParseAddr(s); err == nil {
			out[a] = true
		}
	}
	for _, family := range []string{"-4", "-6"} {
		b, err := exec.CommandContext(ctx, "ip", "-j", family, "route", "show", "table", "all").Output()
		var rs []ipRoute
		if err != nil || json.Unmarshal(b, &rs) != nil {
			continue
		}
		for _, r := range rs {
			add(r.Gateway)
			if r.Via != nil {
				add(r.Via.Host)
			}
			for _, h := range r.Nexthops {
				add(h.Gateway)
				if h.Via != nil {
					add(h.Via.Host)
				}
			}
		}
	}
	return out
}

func quarantineError(err error) error {
	var no quarantine.Refusal
	switch {
	case errors.Is(err, quarantine.ErrNotFound):
		return fail(404, "%s", sentence(err.Error()))
	case errors.As(err, &no):
		return fail(422, "%s", sentence(err.Error()))
	}
	return err
}

func (s *Server) GetQuarantine(context.Context, api.GetQuarantineRequestObject) (api.GetQuarantineResponseObject, error) {
	out := s.Quarantine.Status()
	if len(out.Devices) > 0 {
		names := map[string]*string{}
		if ls, err := leases(); err == nil {
			for _, l := range ls {
				names[strings.ToLower(l.Mac)] = l.Hostname
			}
		}
		for i := range out.Devices {
			out.Devices[i].Hostname = names[model.Str(out.Devices[i].Mac)]
		}
	}
	return api.GetQuarantine200JSONResponse(out), nil
}

func (s *Server) AddToQuarantine(ctx context.Context, r api.AddToQuarantineRequestObject) (api.AddToQuarantineResponseObject, error) {
	text := strings.TrimSpace(model.Str(r.Body.Text))
	if len(text) > 200 || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' }) {
		return nil, fail(422, "Use a reason of up to 200 characters on one line")
	}
	if m := r.Body.Minutes; m != nil && (*m < 1 || *m > 525600) {
		return nil, fail(422, "Use 1 to 525600 minutes")
	}
	c := from(ctx)
	c.detail = strings.TrimSuffix(r.Body.Address+", "+text, ", ")
	d, err := s.Quarantine.Add(ctx, strings.TrimSpace(r.Body.Address), r.Body.Minutes, text, c.Name)
	return api.AddToQuarantine200JSONResponse(d), quarantineError(err)
}

func (s *Server) ReleaseFromQuarantine(ctx context.Context, r api.ReleaseFromQuarantineRequestObject) (api.ReleaseFromQuarantineResponseObject, error) {
	from(ctx).detail = r.Device
	return api.ReleaseFromQuarantine204Response{}, quarantineError(s.Quarantine.Release(ctx, r.Device))
}
