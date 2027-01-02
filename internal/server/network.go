package server

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/alert"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ddns"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ddns/services"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/system"
)

// network has what the network services keep while the firewall runs.
type network struct {
	ddns     *ddns.Updater
	alerts   *alert.Manager
	devices  *diag.Devices
	recorder diag.Recorder
}

// DynamicDNS and Alerts give access to the services behind the API.
func (s *Server) DynamicDNS() *ddns.Updater { return s.network.ddns }
func (s *Server) Alerts() *alert.Manager    { return s.network.alerts }

// GetDynamicDnsServices lists the services and what each one needs.
func (s *Server) GetDynamicDnsServices(context.Context, api.GetDynamicDnsServicesRequestObject) (api.GetDynamicDnsServicesResponseObject, error) {
	need := func(a *services.Ask) *api.DynamicDnsNeed {
		if a == nil {
			return nil
		}
		return &api.DynamicDnsNeed{Label: a.Label, Help: orNone(a.Help), Optional: yes(a.Optional)}
	}
	out := api.GetDynamicDnsServices200JSONResponse{}
	for _, x := range services.All {
		out = append(out, api.DynamicDnsService{
			Code: x.Code, Name: x.Name, Url: orNone(x.URL), Popular: yes(x.Popular), Host: yes(x.Host), Other: yes(x.Generic()), Ipv4Only: yes(x.NoIPv6),
			Account: orNone(x.Account), AccountOnly: yes(x.AccountOnly),
			Username: need(x.Username), Password: need(x.Password), Record: need(x.Record), Server: need(x.Server), Address: need(x.Address),
		})
	}
	return out, nil
}

// orNone and yes leave out what is empty.
func orNone(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func yes(b bool) *bool {
	if !b {
		return nil
	}
	return &b
}

func (s *Server) GetDynamicDns(context.Context, api.GetDynamicDnsRequestObject) (api.GetDynamicDnsResponseObject, error) {
	c := s.engine.Effective()
	return api.GetDynamicDns200JSONResponse(s.network.ddns.Status(c)), nil
}

func (s *Server) GetAlerts(context.Context, api.GetAlertsRequestObject) (api.GetAlertsResponseObject, error) {
	return api.GetAlerts200JSONResponse(s.network.alerts.Recent()), nil
}

func (s *Server) TestAlert(ctx context.Context, r api.TestAlertRequestObject) (api.TestAlertResponseObject, error) {
	d := s.engine.DraftConfig()
	l := model.List(d.Alerts)
	i := slices.IndexFunc(l, func(a api.AlertTarget) bool { return a.Name == r.Body.Name })
	if i < 0 {
		return nil, fail(http.StatusNotFound, "There is no alert named %q", r.Body.Name)
	}
	if err := faultless(d, "alerts", r.Body.Name); err != nil {
		return nil, err
	}
	if err := alert.Send(ctx, l[i], []api.AlertEvent{{Time: time.Now(), Event: "test", Message: "This is a test message"}}, model.Location(d)); err != nil {
		return nil, fail(http.StatusBadGateway, "Not sent: %v", err)
	}
	return api.TestAlert204Response{}, nil
}

// faultless refuses an entry of a draft that could not be committed.
func faultless(d model.Config, list, name string) error {
	for _, p := range model.Validate(d) {
		if len(p.Path) > 1 && p.Path[0] == list && p.Path[1] == name {
			return fail(http.StatusUnprocessableEntity, "%s", p.Message)
		}
	}
	return nil
}

// FindTelegramChats helps to find the number of a chat, which Telegram does not show.
func (s *Server) FindTelegramChats(ctx context.Context, r api.FindTelegramChatsRequestObject) (api.FindTelegramChatsResponseObject, error) {
	token := model.Str(r.Body.Token)
	if name := model.Str(r.Body.Name); name != "" && (token == "" || token == model.SecretMask) {
		token = ""
		for _, a := range model.List(s.engine.DraftConfig().Alerts) {
			if a.Name == name && a.Type == api.AlertTargetTypeTelegram {
				token = model.Str(a.Token)
			}
		}
	}
	l, err := alert.Chats(ctx, token)
	if err != nil {
		return nil, fail(http.StatusBadGateway, "%v", err)
	}
	return api.FindTelegramChats200JSONResponse(l), nil
}

// DeviceName gives the name of the device with an address, or nothing.
func (s *Server) DeviceName(ctx context.Context, address string) string {
	name, _ := s.deviceNames(ctx, s.engine.Effective())(address)
	return name
}

// readNetwork reads an address or a network.
func readNetwork(s *string) (netip.Prefix, error) {
	if model.Str(s) == "" {
		return netip.Prefix{}, nil
	}
	if a, err := netip.ParseAddr(*s); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(*s)
	if err != nil {
		return p, fail(http.StatusUnprocessableEntity, "%q is not an address or a network", *s)
	}
	return p.Masked(), nil
}

func between(name string, n *int, from, to, otherwise int) (int, error) {
	if n == nil {
		return otherwise, nil
	}
	if *n < from || *n > to {
		return 0, fail(http.StatusUnprocessableEntity, "The %s must be between %d and %d", name, from, to)
	}
	return *n, nil
}

func (s *Server) GetConnections(ctx context.Context, r api.GetConnectionsRequestObject) (api.GetConnectionsResponseObject, error) {
	pre, err := readNetwork(r.Params.Address)
	if err != nil {
		return nil, err
	}
	limit, err := between("limit", r.Params.Limit, 1, 5000, 200)
	if err != nil {
		return nil, err
	}
	values, err := between("values", r.Params.Values, 0, 200, 0)
	if err != nil {
		return nil, err
	}
	if !diag.Sorts(model.Str(r.Params.Sort)) {
		return nil, fail(http.StatusBadRequest, "Connections cannot be sorted by %q", *r.Params.Sort)
	}
	c, effective := s.engine.View(), s.engine.Effective()
	l, err := diag.Connections(ctx, diag.Filter{Search: model.Str(r.Params.Search), Sort: model.Str(r.Params.Sort), Values: values, NameOf: s.deviceNames(ctx, c),
		Own: ownAddresses(), HideOwn: r.Params.Own != nil && !*r.Params.Own,
		Network: pre, Port: model.Int(r.Params.Port), Protocol: model.Str(r.Params.Protocol), Limit: limit, Tag: model.Str(r.Params.Tag),
		TagOf:       func(mark uint32) string { return model.TagOfMark(c, mark) },
		BandwidthOf: func(mark uint32) string { return model.BandwidthOfMark(effective, mark) }})
	return api.GetConnections200JSONResponse(l), err
}

// ownAddresses lists the addresses of all interfaces, also those that the
// firewall made for its own services.
func ownAddresses() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out[p.Addr().Unmap()] = true
		}
	}
	return out
}

// GetTraffic measures the devices in the inside networks, and those next to the
// firewall on a network that also leads to the internet.
func (s *Server) GetTraffic(ctx context.Context, _ api.GetTrafficRequestObject) (api.GetTrafficResponseObject, error) {
	c := s.engine.Effective()
	name := s.deviceNames(ctx, c)
	out := s.network.devices.Read(searched(c))
	for n := range out {
		d := &out[n]
		called, mac := name(d.Address)
		if mac != "" {
			d.Mac = &mac
		}
		if called != "" {
			d.Name = &called
		}
	}
	return api.GetTraffic200JSONResponse(out), nil
}

// deviceNames returns a function that finds the name and the hardware address
// of the device with an address. What is not known is empty.
func (s *Server) deviceNames(ctx context.Context, c model.Config) func(address string) (name, mac string) {
	names := map[string]string{} // by hardware address and by address
	for _, d := range s.Discovery.List() {
		if n := cmp.Or(d.Hostname, d.Name); n != "" && d.Connected {
			names[d.MAC] = n
			for _, a := range d.Addresses {
				names[a] = n
			}
		}
	}
	for _, d := range c.Dhcp {
		for _, r := range model.List(d.Reservations) {
			names[r.Address], names[strings.ToLower(r.Mac)] = r.Name, r.Name
		}
	}
	if l, err := leases(); err == nil {
		for _, x := range l {
			if x.Hostname != nil {
				names[x.Address] = *x.Hostname
				if x.Mac != "" {
					names[strings.ToLower(x.Mac)] = *x.Hostname
				}
			}
		}
	}
	for _, d := range c.Devices {
		for _, a := range model.List(d.Addresses) {
			names[a] = d.Name
		}
		for _, m := range model.List(d.Macs) {
			if mac, err := net.ParseMAC(m); err == nil {
				names[mac.String()] = d.Name
			}
		}
	}
	macs := hardware(ctx)
	return func(address string) (string, string) {
		mac := macs[address]
		if n := names[mac]; mac != "" && n != "" {
			return n, mac
		}
		return names[address], mac
	}
}

// inside finds the networks with devices from the addresses in force, which
// includes networks from the provider's IPv6 prefix.
func inside(c model.Config) []diag.Inside {
	// A way to the internet is not an inside network.
	outward := map[string]bool{}
	for _, r := range c.Routes {
		if gw, err := netip.ParseAddr(r.Gateway); err == nil && strings.HasSuffix(r.Destination, "/0") {
			outward[model.GatewayInterface(c, gw)] = true
		}
	}
	if c.Sdwan != nil {
		for _, l := range model.List(c.Sdwan.Lines) {
			outward[l.Interface] = true
		}
	}
	return addressed(c, func(i api.Interface) bool {
		return !model.FromProvider(i) && !model.Unaddressed(i) && !outward[i.Name]
	})
}

// addressed finds the networks of the interfaces that fit, from the addresses
// in force.
func addressed(c model.Config, fits func(api.Interface) bool) []diag.Inside {
	var out []diag.Inside
	for _, i := range c.Interfaces {
		if !fits(i) {
			continue
		}
		dev, err := net.InterfaceByName(i.Name)
		if err != nil {
			continue
		}
		as, _ := dev.Addrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
				out = append(out, diag.Inside{Interface: i.Name, Network: p.Masked(), Own: p.Addr()})
			}
		}
	}
	return out
}

// TestPolicy answers which rule decides about some traffic.
func (s *Server) TestPolicy(ctx context.Context, r api.TestPolicyRequestObject) (api.TestPolicyResponseObject, error) {
	b := r.Body
	q := diag.Question{Protocol: string(b.Protocol), Interface: model.Str(b.Interface), App: model.Str(b.App)}
	if b.Dscp != nil {
		q.Dscp = string(*b.Dscp)
	}
	for _, x := range []struct {
		s  string
		to *netip.Addr
	}{{b.Source, &q.Source}, {b.Destination, &q.Destination}} {
		a, err := netip.ParseAddr(x.s)
		if err != nil || a.Zone() != "" {
			return nil, fail(http.StatusUnprocessableEntity, "%q is not an IP address", x.s)
		}
		*x.to = a.Unmap()
	}
	if q.Source.Is4() != q.Destination.Is4() {
		return nil, fail(http.StatusUnprocessableEntity, "Both addresses must be IPv4 or both IPv6")
	}
	switch q.Protocol {
	case "tcp", "udp":
		p, err := between("port", b.Port, 1, 65535, 0)
		if err != nil {
			return nil, err
		} else if p == 0 {
			return nil, fail(http.StatusUnprocessableEntity, "Enter the destination port")
		}
		q.Port = p
	case "icmp":
	default:
		return nil, fail(http.StatusUnprocessableEntity, "Choose tcp, udp or icmp")
	}
	c := s.engine.Effective()
	if model.Bool(b.Draft) {
		c = model.Effective(s.engine.DraftConfig())
	}
	res, err := s.judge(ctx, c, q)
	if err != nil {
		return nil, fail(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
	}
	return api.TestPolicy200JSONResponse(res), nil
}

// judge works out what c does with new traffic, with what is known about the sender.
func (s *Server) judge(ctx context.Context, c model.Config, q diag.Question) (api.PolicyTestResult, error) {
	q.Hardware = hardware(ctx)[q.Source.String()]
	q.Waiting = s.Guests != nil && s.Guests.Waiting(c, q.Hardware, q.Source)
	for _, h := range diag.Holding(ctx, c) {
		q.Held = append(q.Held, h)
	}
	if s.Quarantine != nil {
		q.Blocked = s.Quarantine.IsBlocked(c, q.Source)
		q.Isolated, q.Restricted = s.Quarantine.Which(c, q.Hardware, q.Source, q.Destination)
	}
	return diag.Policy(c, s.engine.Contents(c), diag.System{
		Route:    func(a netip.Addr, vrf string) (diag.Hop, error) { return diag.Route(ctx, a, vrf) },
		Up:       diag.Up,
		Steering: s.engine.Steering(c),
	}, q)
}

// MayReach reports whether the policies let a user reach a server with SSH from their
// own address. The bastion asks it for servers that follow the policies.
func (s *Server) MayReach(user string, groups []string, from netip.Addr, to netip.AddrPort) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.judge(ctx, s.engine.Effective(), diag.Question{Source: from, Destination: to.Addr(), Protocol: "tcp", Port: int(to.Port()), App: "ssh", User: user, Groups: groups})
	return res.Action == string(api.PolicyActionAllow), err
}

// CapturePackets checks the request. The answer does the recording.
func (s *Server) CapturePackets(ctx context.Context, r api.CapturePacketsRequestObject) (api.CapturePacketsResponseObject, error) {
	p := r.Params
	pre, err := readNetwork(p.Address)
	if err != nil {
		return nil, err
	}
	if _, err := net.InterfaceByName(p.Interface); err != nil || strings.HasPrefix(p.Interface, "-") {
		return nil, fail(http.StatusUnprocessableEntity, "There is no interface named %q", p.Interface)
	}
	c := diag.Capture{Interface: p.Interface, Network: pre}
	if c.Port, err = between("port", p.Port, 1, 65535, 0); err != nil {
		return nil, err
	}
	if c.Seconds, err = between("time", p.Seconds, 1, 3600, 30); err != nil {
		return nil, err
	}
	if c.Packets, err = between("number of packets", p.Packets, 1, 1000000, 10000); err != nil {
		return nil, err
	}
	if p.Protocol != nil {
		c.Protocol = string(*p.Protocol)
	}
	c.Text = p.Format != nil && *p.Format == "text"
	c.Web = model.WebPort(s.engine.View())
	c.Client, _ = netip.ParseAddr(from(ctx).addr)
	if a, ok := ctx.Value(http.LocalAddrContextKey).(*net.TCPAddr); ok {
		c.Local = a.AddrPort().Addr().Unmap()
	}
	running := s.engine.Effective()
	fast := render.FastPathPorts(running)
	if s.FastPath && !slices.Contains(fast, p.Interface) && !physical(running, p.Interface) {
		c.FastPath = system.Present(fast)
		c.Allowed = func() []string {
			now := s.engine.Effective()
			return render.FastPathPorts(now)
		}
	}
	from(ctx).detail = "on " + p.Interface
	return recording{ctx, s, c}, nil
}

func physical(c model.Config, name string) bool {
	i, ok := model.FindInterface(c, name)
	return ok && i.Type == api.InterfaceTypeEthernet
}

type recording struct {
	ctx context.Context
	s   *Server
	c   diag.Capture
}

type flushing struct {
	w http.ResponseWriter
	c *http.ResponseController
}

func (f flushing) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	_ = f.c.Flush()
	return n, err
}

// VisitCapturePacketsResponse streams the recording.
func (r recording) VisitCapturePacketsResponse(w http.ResponseWriter) error {
	out := flushing{w, http.NewResponseController(w)}
	err := r.s.network.recorder.Record(r.ctx, r.c, io.Writer(out), func() {
		if r.c.Text {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.pcap"`, r.c.Interface, time.Now().Format("20060102-150405")))
		}
		w.WriteHeader(http.StatusOK)
		_ = out.c.Flush()
	})
	if errors.Is(err, diag.ErrBusy) {
		return fail(http.StatusTooManyRequests, "%s", sentence(err.Error()))
	}
	return err
}

func leases() ([]api.Lease, error) {
	out := []api.Lease{}
	f, err := os.Open(render.LeaseFile)
	if err != nil {
		return out, nil // no lease was given yet
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		w := strings.Fields(sc.Text())
		if len(w) < 4 {
			continue
		}
		exp, err := strconv.ParseInt(w[0], 10, 64)
		a, err2 := netip.ParseAddr(w[2])
		if err != nil || err2 != nil {
			continue
		}
		l := api.Lease{Address: w[2], Mac: w[1], Expires: time.Unix(exp, 0)}
		if a.Is6() {
			l.Mac = "" // the number of a DHCPv6 lease is there instead
		}
		if w[3] != "*" {
			l.Hostname = &w[3]
		}
		out = append(out, l)
	}
	return out, sc.Err()
}
