package server

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/discover"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/quarantine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/routes"
)

// UseQuarantine connects quarantine to the network.
func (s *Server) UseQuarantine(m *quarantine.Manager) {
	s.Quarantine = m
	m.Contents = s.engine.Contents
	m.Who = func(a netip.Addr) (string, []string) {
		for _, k := range s.engine.Identities().All(s.engine.Effective()) {
			if k.Addr == a {
				return k.User, k.Groups
			}
		}
		return "", nil
	}
	m.Infrastructure = s.infrastructure
	s.Discovery.Joined = m.Joined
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
		for a := range routes.Gateways(ctx) {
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
			return quarantine.Place{Interface: ns[i].Interface, MAC: ns[i].MAC, Gateway: routes.Gateways(ctx)[a]}, true, nil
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

func quarantineError(err error) error {
	var no quarantine.Refusal
	switch {
	case errors.Is(err, quarantine.ErrNotFound), errors.Is(err, quarantine.ErrNotWaiting), errors.Is(err, quarantine.ErrNotBlocked):
		return fail(404, "%s", sentence(err.Error()))
	case errors.As(err, &no):
		return fail(422, "%s", sentence(err.Error()))
	}
	return err
}

func (s *Server) GetQuarantine(context.Context, api.GetQuarantineRequestObject) (api.GetQuarantineResponseObject, error) {
	out := s.Quarantine.Status()
	name := s.names()
	for _, l := range [][]api.QuarantinedDevice{out.Devices, out.Waiting} {
		for i := range l {
			l[i].Hostname = name(l[i].Id)
		}
	}
	return api.GetQuarantine200JSONResponse(out), nil
}

// names finds the name of a device by its hardware address, or that of one
// behind another router, which has none.
func (s *Server) names() func(id string) *string {
	known := map[string]*string{}
	for _, d := range s.Discovery.List() {
		if n := cmp.Or(d.Hostname, d.Name); n != "" {
			known[d.MAC] = &n
		}
	}
	if ls, err := leases(); err == nil {
		for _, l := range ls {
			if model.Str(l.Hostname) != "" {
				known[strings.ToLower(l.Mac)] = l.Hostname
			}
		}
	}
	for _, d := range s.engine.Effective().Devices {
		for _, m := range model.List(d.Macs) {
			known[strings.ToLower(m)] = &d.Name
		}
	}
	return func(id string) *string { return known[id] }
}

// infrastructure lists what the network depends on, as far as c and the
// connected controllers tell.
func (s *Server) infrastructure(c model.Config) []quarantine.Protected {
	var out []quarantine.Protected
	add := func(role, name string, hosts ...string) {
		for _, h := range hosts {
			if u, err := url.Parse(h); err == nil && u.Host != "" {
				h = u.Hostname()
			} else if host, _, err := net.SplitHostPort(h); err == nil {
				h = host
			}
			a, err := netip.ParseAddr(strings.TrimSpace(h))
			if err != nil {
				i := slices.IndexFunc(model.List(c.Dns.Hosts), func(x api.DnsHost) bool { return strings.EqualFold(x.Name, h) })
				if i < 0 {
					continue
				}
				if a, err = netip.ParseAddr(model.List(c.Dns.Hosts)[i].Address); err != nil {
					continue
				}
			}
			if a = a.Unmap(); a.IsPrivate() && !slices.ContainsFunc(out, func(p quarantine.Protected) bool { return p.Addr == a }) {
				out = append(out, quarantine.Protected{Addr: a, Name: cmp.Or(name, h), Role: role})
			}
		}
	}
	add("DNS server", "", c.Dns.Forwarders...)
	for _, d := range model.List(c.Dns.Domains) {
		add("DNS server", d.Name, model.List(d.Servers)...)
	}
	for _, d := range model.List(c.Dns.EncryptedForwarders) {
		add("DNS server", d.Name, model.List(d.Addresses)...)
	}
	for _, d := range model.List(c.DhcpRelay) {
		add("DHCP server", "", model.List(d.Servers)...)
	}
	add("NTP server", "", c.Ntp.Servers...)
	for _, x := range model.List(c.Controllers) {
		add("Network controller", x.Name, x.Address)
	}
	for _, p := range model.List(c.SignIn.Providers) {
		add("Authentication server", p.Name, model.Str(p.Server))
	}
	for _, r := range model.List(c.RadiusServers) {
		add("Authentication server", r.Name, r.Address)
	}
	if c.Telemetry != nil {
		for _, l := range model.List(c.Telemetry.LogServers) {
			add("Log server", l.Name, l.Host)
		}
	}
	for _, b := range model.List(c.Backups) {
		add("Backup server", b.Name, model.Str(b.Server), model.Str(b.Url))
	}
	for _, n := range s.Controllers.All() {
		for _, e := range n.Equipment {
			if e.MAC != "" {
				out = append(out, quarantine.Protected{MAC: strings.ToLower(e.MAC), Name: cmp.Or(e.Name, e.Model, e.MAC), Role: "Switch or access point"})
			}
		}
	}
	return out
}

// startQuarantine fills in what quarantine begins with when next turns it on.
func (s *Server) startQuarantine(ctx context.Context, next *model.Config) {
	c := from(ctx)
	model.StartQuarantine(s.engine.DraftConfig(), next, c.Name, hardware(ctx)[c.addr], time.Now())
}

func (s *Server) ChangeQuarantine(ctx context.Context, r api.ChangeQuarantineRequestObject) (api.ChangeQuarantineResponseObject, error) {
	if _, _, err := byHand(&api.QuarantineRequest{Minutes: r.Body.Minutes}); err != nil {
		return nil, err
	}
	action := ""
	if r.Body.Action != nil {
		if !r.Body.Action.Valid() {
			return nil, fail(422, "Choose restrict, isolate or disconnect")
		}
		action = string(*r.Body.Action)
	}
	c := from(ctx)
	c.detail = r.Device
	d, err := s.Quarantine.Change(ctx, r.Device, r.Body.Minutes, api.QuarantineAction(action), c.Name)
	return api.ChangeQuarantine200JSONResponse(d), quarantineError(err)
}

func (s *Server) ApproveQuarantine(ctx context.Context, r api.ApproveQuarantineRequestObject) (api.ApproveQuarantineResponseObject, error) {
	c := from(ctx)
	c.detail = r.Device
	d, err := s.Quarantine.Approve(ctx, r.Device, c.Name)
	return api.ApproveQuarantine200JSONResponse(d), quarantineError(err)
}

func (s *Server) GetQuarantineHistory(_ context.Context, r api.GetQuarantineHistoryRequestObject) (api.GetQuarantineHistoryResponseObject, error) {
	out := s.Quarantine.History(model.Str(r.Params.Device))
	name := s.names()
	for i := range out {
		out[i].Hostname = name(out[i].Device)
	}
	return api.GetQuarantineHistory200JSONResponse(out), nil
}

func (s *Server) PreviewQuarantine(ctx context.Context, _ api.PreviewQuarantineRequestObject) (api.PreviewQuarantineResponseObject, error) {
	c := s.engine.DraftConfig()
	if _, on := model.Quarantine(c); !on {
		// What would happen if somebody turned it on.
		q := api.Quarantine{}
		if c.Quarantine != nil {
			q = *c.Quarantine
		}
		q.Enabled = model.Ptr(true)
		c.Quarantine = &q
		s.startQuarantine(ctx, &c)
	}
	out := s.Quarantine.Preview(model.Effective(c))
	name := s.names()
	for i := range out.Devices {
		out.Devices[i].Hostname = name(out.Devices[i].Device)
	}
	return api.PreviewQuarantine200JSONResponse(out), nil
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
	action := ""
	if r.Body.Action != nil {
		if !r.Body.Action.Valid() {
			return nil, fail(422, "Choose restrict, isolate or disconnect")
		}
		action = string(*r.Body.Action)
	}
	d, err := s.Quarantine.Add(ctx, address, r.Body.Minutes, api.QuarantineAction(action), text, c.Name)
	return api.AddToQuarantine200JSONResponse(d), quarantineError(err)
}

func (s *Server) ReleaseFromQuarantine(ctx context.Context, r api.ReleaseFromQuarantineRequestObject) (api.ReleaseFromQuarantineResponseObject, error) {
	from(ctx).detail = r.Device
	return api.ReleaseFromQuarantine204Response{}, quarantineError(s.Quarantine.Release(ctx, r.Device, from(ctx).Name))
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
