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
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/diag"
	"github.com/piwi3910/NG-Firewall/internal/discover"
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
	m.Near = func(ctx context.Context, p netip.Prefix) bool {
		for a := range gateways(ctx) {
			if p.Contains(a) {
				return true
			}
		}
		as, _ := net.InterfaceAddrs()
		return slices.ContainsFunc(as, func(a net.Addr) bool {
			n, ok := a.(*net.IPNet)
			if !ok {
				return false
			}
			own, _ := netip.AddrFromSlice(n.IP)
			return p.Contains(own.Unmap())
		})
	}
	m.Find = func(ctx context.Context, a netip.Addr) (quarantine.Place, error) {
		known := func() (quarantine.Place, bool, error) {
			ns, err := m.Neighbours(ctx)
			i := slices.IndexFunc(ns, func(n quarantine.Neighbour) bool { return n.Addr == a })
			if err != nil || i < 0 {
				return quarantine.Place{}, false, err
			}
			return quarantine.Place{Interface: ns[i].Interface, MAC: ns[i].MAC, Gateway: gateways(ctx)[a]}, true, nil
		}
		if p, ok, err := known(); ok || err != nil {
			return p, err
		}
		hop, err := diag.Route(ctx, a, "")
		if err != nil || hop.Local || !connected(hop.Interface, a) {
			return quarantine.Place{Interface: hop.Interface, Outside: hop.Default, Own: hop.Local}, err
		}
		// The kernel forgets devices that are quiet. Without its hardware
		// address, a device would be free again with another IP address.
		discover.Touch(hop.Interface, a)
		for range 10 {
			select {
			case <-ctx.Done():
				return quarantine.Place{}, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
			if p, ok, err := known(); ok || err != nil {
				return p, err
			}
		}
		return quarantine.Place{Interface: hop.Interface, Outside: hop.Default}, nil
	}
}

// connected reports whether a is on the network of an interface itself, not
// behind a router.
func connected(iface string, a netip.Addr) bool {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return false
	}
	as, _ := i.Addrs()
	return slices.ContainsFunc(as, func(x net.Addr) bool {
		n, ok := x.(*net.IPNet)
		return ok && n.Contains(a.AsSlice())
	})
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
	case errors.Is(err, quarantine.ErrNotFound), errors.Is(err, quarantine.ErrNotBlocked):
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

// byHand checks a request to cut something off.
func byHand(r *api.QuarantineRequest) (address, text string, err error) {
	text = strings.TrimSpace(model.Str(r.Text))
	if len(text) > 200 || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' }) {
		return "", "", fail(422, "Use a reason of up to 200 characters on one line")
	}
	if r.Minutes != nil && (*r.Minutes < 1 || *r.Minutes > 525600) {
		return "", "", fail(422, "Use 1 to 525600 minutes")
	}
	return strings.TrimSpace(r.Address), text, nil
}

func (s *Server) AddToQuarantine(ctx context.Context, r api.AddToQuarantineRequestObject) (api.AddToQuarantineResponseObject, error) {
	address, text, err := byHand(r.Body)
	if err != nil {
		return nil, err
	}
	c := from(ctx)
	c.detail = strings.TrimSuffix(address+", "+text, ", ")
	d, err := s.Quarantine.Add(ctx, address, r.Body.Minutes, text, c.Name)
	return api.AddToQuarantine200JSONResponse(d), quarantineError(err)
}

func (s *Server) ReleaseFromQuarantine(ctx context.Context, r api.ReleaseFromQuarantineRequestObject) (api.ReleaseFromQuarantineResponseObject, error) {
	from(ctx).detail = r.Device
	return api.ReleaseFromQuarantine204Response{}, quarantineError(s.Quarantine.Release(ctx, r.Device))
}

// GetBlocked also lists the senders that went over the limits of a policy.
func (s *Server) GetBlocked(ctx context.Context, _ api.GetBlockedRequestObject) (api.GetBlockedResponseObject, error) {
	out := s.Quarantine.Blocked()
	for _, h := range diag.Holding(ctx, s.engine.Effective()) {
		name := h.Policy.Name
		out.Senders = append(out.Senders, api.BlockedSender{Address: h.Address.String(), Reason: "limit", Policy: &name, Text: "Went over a limit of the policy " + name,
			Since: h.Until.Add(-h.Policy.Time()), Until: h.Until})
	}
	slices.SortStableFunc(out.Senders, func(a, b api.BlockedSender) int { return b.Since.Compare(a.Since) })
	return api.GetBlocked200JSONResponse(out), nil
}

func (s *Server) BlockSender(ctx context.Context, r api.BlockSenderRequestObject) (api.BlockSenderResponseObject, error) {
	address, text, err := byHand(r.Body)
	if err != nil {
		return nil, err
	}
	c := from(ctx)
	c.detail = strings.TrimSuffix(address+", "+text, ", ")
	d, err := s.Quarantine.Block(ctx, address, r.Body.Minutes, text, c.Name)
	return api.BlockSender200JSONResponse(d), quarantineError(err)
}

func (s *Server) UnblockSender(ctx context.Context, r api.UnblockSenderRequestObject) (api.UnblockSenderResponseObject, error) {
	from(ctx).detail = r.Params.Address
	freed := false
	for _, h := range diag.Holding(ctx, s.engine.Effective()) {
		if h.Address.String() == r.Params.Address {
			if err := diag.Free(ctx, h); err != nil {
				return nil, err
			}
			freed = true
		}
	}
	err := s.Quarantine.Unblock(ctx, r.Params.Address)
	if freed && errors.Is(err, quarantine.ErrNotBlocked) {
		err = nil
	}
	return api.UnblockSender204Response{}, quarantineError(err)
}
