package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ddns"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// Names of the tunnels for phones. Each has a zone with the same name.
const (
	PhoneTunnel = "phones"
	GuestTunnel = "vpn-guests"
	phonePort   = 51820
)

// tunnelPlan is what a tunnel for phones consists of.
type tunnelPlan struct {
	name      string
	policies  []api.Policy
	standards []api.Standard
}

func find[T any](list []T, match func(T) bool) *T {
	if i := slices.IndexFunc(list, match); i >= 0 {
		return &list[i]
	}
	return nil
}

func interfaceNamed(c *model.Config, name string) *api.Interface {
	return find(c.Interfaces, func(i api.Interface) bool { return i.Name == name })
}

// internetZones lists the zones that lead to the internet: those with source
// NAT, or else those of a connection to a provider.
func internetZones(c model.Config) []string {
	var out []string
	for _, n := range model.Effective(c).SourceNat {
		if !model.Bool(n.Disabled) && !model.Bool(n.Keep) && !slices.Contains(out, n.To) {
			out = append(out, n.To)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, z := range c.Zones {
		if slices.ContainsFunc(z.Interfaces, func(n string) bool {
			i := interfaceNamed(&c, n)
			return i != nil && model.FromProvider(*i)
		}) {
			out = append(out, z.Name)
		}
	}
	return out
}

// homeZone finds the zone whose rights phones get: the one that manages the
// firewall and has a policy to the internet.
func homeZone(c model.Config) string {
	net := internetZones(c)
	best, score := "", 0
	for _, z := range c.Zones {
		if slices.Contains(net, z.Name) || z.Name == PhoneTunnel || z.Name == GuestTunnel || len(z.Interfaces) == 0 {
			continue
		}
		n := 1
		if slices.Contains(model.List(z.Access), api.ZoneAccessHttps) {
			n += 2
		}
		if slices.ContainsFunc(c.Policies, func(p api.Policy) bool {
			return p.From == z.Name && slices.Contains(net, p.To) && p.Action == api.PolicyActionAllow && !model.Bool(p.Disabled)
		}) {
			n++
		}
		if n > score {
			best, score = z.Name, n
		}
	}
	return best
}

// PhoneVPN says at which address phones can connect, and what is in the way.
// live returns the addresses that an interface has now.
func (e *Engine) PhoneVPN(live func(name string) ([]netip.Addr, error)) api.PhoneVpn {
	c := e.Effective()
	out := api.PhoneVpn{Warnings: []string{}}
	if z := homeZone(c); z != "" {
		out.Zone = &z
	}
	out.Ready = interfaceNamed(&c, PhoneTunnel) != nil
	host, warnings := outsideAddress(c, live)
	for _, n := range []string{PhoneTunnel, GuestTunnel} {
		if i := interfaceNamed(&c, n); i != nil && model.Str(model.Wireguard(*i).PublicAddress) != "" {
			out.Address = model.Wireguard(*i).PublicAddress
			if _, err := netip.ParseAddr(*out.Address); err == nil && host != "" && host != *out.Address {
				out.Warnings = append(out.Warnings, fmt.Sprintf("Phones connect to %s, but this firewall is now at %s", *out.Address, host))
			}
			return out
		}
	}
	out.Address = &host
	out.Warnings = append(out.Warnings, warnings...)
	return out
}

func outsideAddress(c model.Config, live func(name string) ([]netip.Addr, error)) (string, []string) {
	net := internetZones(c)
	var v4, v6 netip.Addr
	changes := false
	for _, z := range c.Zones {
		if !slices.Contains(net, z.Name) {
			continue
		}
		for _, n := range z.Interfaces {
			addrs, _ := live(n) // not connected now
			for _, a := range addrs {
				switch {
				case !ddns.Public(a):
				case a.Is4() && !v4.IsValid():
					v4 = a
					i := interfaceNamed(&c, n)
					changes = i != nil && i.Mode != api.InterfaceModeStatic
				case a.Is6() && !v6.IsValid():
					v6 = a
				}
			}
		}
	}
	var warn []string
	const hidden = "Another router or your provider stands between this firewall and the internet. Phones connect only if that router passes the UDP port on to this firewall. If your provider shares one address between customers, use Tailscale instead"
	for _, d := range model.List(c.DynamicDns) {
		if !model.Bool(d.Disabled) {
			if !v4.IsValid() && (!v6.IsValid() || !model.Bool(d.Ipv6)) {
				warn = append(warn, hidden)
			}
			return d.Hostname, warn
		}
	}
	switch {
	case v4.IsValid():
		if changes {
			warn = append(warn, "Your provider can change this address, and phones then lose the way. Set up dynamic DNS first, and use its name here")
		}
		return v4.String(), warn
	case v6.IsValid():
		return v6.String(), []string{"This firewall can only be reached over IPv6. Phones connect only from networks that have it"}
	}
	return "", []string{hidden}
}

// AddPhone lets a device connect at once: it makes the tunnel when there is
// none, and commits nothing else. guard can refuse the change.
func (e *Engine) AddPhone(ctx context.Context, user string, req api.PhoneRequest, live func(name string) ([]netip.Addr, error), wrap func(func(*model.Config) error) func(*model.Config) error) (api.VpnClient, error) {
	name := PhoneTunnel
	if req.Reach != nil && *req.Reach == api.PhoneRequestReachInternet {
		name = GuestTunnel
	}
	if model.Str(req.Expires) != "" {
		if end, err := time.Parse(time.RFC3339, *req.Expires); err != nil || !end.After(time.Now()) {
			return api.VpnClient{}, vpnError("Choose an end in the future")
		}
	}
	host := model.Str(req.Address)
	if host == "" {
		host = model.Str(e.PhoneVPN(live).Address)
	}
	var out api.VpnClient
	var made model.Config // the running configuration with the phone
	var plan tunnelPlan
	change := func(c *model.Config) error {
		if made.Interfaces != nil {
			return followPhone(c, made, plan, req.Name)
		}
		var err error
		if plan, err = makeTunnel(c, name, host, live); err != nil {
			return err
		}
		i := interfaceNamed(c, name)
		if req.Address != nil && host != "" {
			i.Wireguard.PublicAddress = &host
		}
		if out, err = addWireguardClient(*c, i, api.VpnClientRequest{Name: req.Name, User: req.User, Expires: req.Expires}); err != nil {
			return err
		}
		made = model.Clone(*c)
		return nil
	}
	comment := "Let " + req.Name + " connect with the VPN"
	_, err := e.Change(ctx, user, comment, 0, wrap(change))
	return out, err
}

// followPhone gives the draft the phone too. What the draft has already, or has
// changed, stays as it is.
func followPhone(c *model.Config, made model.Config, plan tunnelPlan, phone string) error {
	from := interfaceNamed(&made, plan.name)
	i := interfaceNamed(c, plan.name)
	switch {
	case i == nil && len(model.Peers(*from)) > 1:
		return errors.New("the tunnel is not in the draft any more")
	case i == nil:
		c.Interfaces = append(c.Interfaces, *from)
	case i.Type != api.InterfaceTypeWireguard || i.Wireguard == nil:
		return fmt.Errorf("%s is another interface in the draft", plan.name)
	default:
		peers := slices.Clone(model.Peers(*i))
		peers = append(peers, *find(model.Peers(*from), func(p api.WireguardPeer) bool { return p.Name == phone }))
		i.Wireguard.Peers = &peers
		i.Wireguard.PublicAddress = from.Wireguard.PublicAddress
	}
	if !slices.ContainsFunc(c.Zones, func(z api.Zone) bool { return slices.Contains(z.Interfaces, plan.name) }) {
		z := find(c.Zones, func(z api.Zone) bool { return z.Name == plan.name })
		if z == nil {
			c.Zones = append(c.Zones, *find(made.Zones, func(z api.Zone) bool { return z.Name == plan.name }))
		} else {
			z.Interfaces = append(z.Interfaces, plan.name)
		}
	}
	for _, p := range plan.policies {
		if !slices.ContainsFunc(c.Policies, func(o api.Policy) bool { return o.Name == p.Name }) {
			c.Policies = append(c.Policies, p)
		}
	}
	for _, n := range plan.standards {
		addStandard(c, n)
	}
	return nil
}

// makeTunnel adds the tunnel with its zone and policies, unless it exists.
func makeTunnel(c *model.Config, name, host string, live func(string) ([]netip.Addr, error)) (tunnelPlan, error) {
	plan := tunnelPlan{name: name}
	if i := interfaceNamed(c, name); i != nil {
		if i.Type != api.InterfaceTypeWireguard {
			return plan, vpnError("The interface %s is not a WireGuard tunnel. Give it another name first", name)
		}
		return plan, nil
	}
	if host == "" {
		return plan, vpnError("No public address was found. Enter the internet name or address of this firewall")
	}
	home, net := homeZone(*c), internetZones(*c)
	if home == "" || len(net) == 0 {
		return plan, vpnError("Set up a zone for your own devices and one for the internet first")
	}
	own, ok := freeNetwork(model.Effective(*c), live)
	if !ok {
		return plan, vpnError("There is no free network for the tunnel")
	}
	c.Interfaces = append(c.Interfaces, api.Interface{
		Name: name, Type: api.InterfaceTypeWireguard, Mode: api.InterfaceModeStatic, Addresses: &[]string{own.String(), privateNetwork().String()},
		Description: model.Ptr(map[string]string{PhoneTunnel: "Phones and laptops on the road", GuestTunnel: "Guests who only use the internet connection"}[name]),
		Wireguard:   &api.WireguardSettings{PrivateKey: model.Ptr(model.NewWireguardKey()), ListenPort: model.Ptr(freePort(*c)), PublicAddress: &host},
	})
	if z := find(c.Zones, func(z api.Zone) bool { return z.Name == name }); z != nil {
		z.Interfaces = append(z.Interfaces, name)
	} else {
		c.Zones = append(c.Zones, api.Zone{Name: name, Interfaces: []string{name}, Access: &[]api.ZoneAccess{api.ZoneAccessDns, api.ZoneAccessPing}})
	}
	if slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return p.From == name }) {
		return plan, nil // prepared by hand
	}
	free := func(base string, taken func(string) bool) string {
		base = base[:min(len(base), 28)]
		out := base
		for n := 2; taken(out); n++ {
			out = fmt.Sprintf("%s-%d", base, n)
		}
		return out
	}
	add := func(p api.Policy, base string) {
		p.Name = free(base, func(s string) bool {
			return slices.ContainsFunc(c.Policies, func(o api.Policy) bool { return o.Name == s })
		})
		p.From = name
		plan.policies = append(plan.policies, p)
		c.Policies = append(c.Policies, p)
	}
	guest := name == GuestTunnel
	if !guest {
		add(api.Policy{To: home, Action: api.PolicyActionAllow}, name+"-"+home)
	}
	allowed := false
	for _, p := range slices.Clone(c.Policies) {
		// A policy about certain devices at home says nothing about phones.
		if p.From != home || model.Bool(p.Disabled) || len(model.List(p.Sources)) > 0 || p.To == home ||
			p.SendTo != nil || p.Action == api.PolicyActionContinue ||
			guest && (!slices.Contains(net, p.To) || len(model.List(p.Users)) > 0) {
			continue
		}
		if guest {
			p.Decrypt, p.Tls = nil, nil // guests do not trust our certificate
		}
		allowed = allowed || slices.Contains(net, p.To) && p.Action == api.PolicyActionAllow
		add(p, name+"-"+p.Name)
	}
	if !allowed && guest {
		for _, z := range net {
			add(api.Policy{To: z, Action: api.PolicyActionAllow}, name+"-"+z)
		}
	}
	for _, z := range net {
		if !slices.ContainsFunc(model.Effective(*c).SourceNat, func(n api.SourceNat) bool {
			return !model.Bool(n.Disabled) && n.To == z && (model.Str(n.From) == "" || *n.From == name) && !model.Bool(n.Keep) && len(model.List(n.Sources))+len(model.List(n.Destinations))+len(model.List(n.Services))+len(model.List(n.Tags)) == 0 && model.Bool(n.Ipv6)
		}) {
			// The private IPv6 network of the tunnel needs it too.
			n := api.Standard{From: &name, To: z, Sender: &api.PolicySender{Use: model.Ptr(api.PolicySenderUseOutgoing), Ipv6: model.Ptr(true)}}
			n.Name = free(name+"-"+z, func(s string) bool {
				return slices.ContainsFunc(model.List(c.Standards), func(o api.Standard) bool { return o.Name == s })
			})
			plan.standards = append(plan.standards, n)
			addStandard(c, n)
		}
	}
	return plan, nil
}

// addStandard adds s unless there is one with its name.
func addStandard(c *model.Config, s api.Standard) {
	if !slices.ContainsFunc(model.List(c.Standards), func(o api.Standard) bool { return o.Name == s.Name }) {
		c.Standards = model.Ptr(append(slices.Clone(model.List(c.Standards)), s))
	}
}

// privateNetwork makes an IPv6 network that nobody else has (RFC 4193), with the
// address of the firewall in it. Phones keep it when the provider changes the
// prefix.
func privateNetwork() netip.Prefix {
	b := [16]byte{0: 0xfd, 15: 1}
	_, _ = rand.Read(b[1:6]) // never fails
	return netip.PrefixFrom(netip.AddrFrom16(b), 64)
}

// freeNetwork picks a network for a tunnel that nothing known here uses.
func freeNetwork(c model.Config, live func(string) ([]netip.Addr, error)) (netip.Prefix, bool) {
	var used []netip.Prefix
	note := func(words ...string) {
		for _, w := range words {
			if p, err := netip.ParsePrefix(w); err == nil && p.Bits() > 0 {
				used = append(used, p)
			} else if a, err := netip.ParseAddr(w); err == nil {
				used = append(used, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	routes := slices.Clone(c.Routes)
	for _, v := range model.List(c.Vrfs) {
		routes = append(routes, model.List(v.Routes)...)
	}
	for _, r := range routes {
		note(r.Destination)
	}
	for _, i := range c.Interfaces {
		note(model.List(i.Addresses)...)
		for _, p := range model.Peers(i) {
			note(model.List(p.Networks)...)
		}
		s := model.Ipsec(i)
		note(model.Str(s.AddressPool), model.Str(s.AddressPoolIpv6))
		note(model.List(s.RemoteNetworks)...)
		addrs, _ := live(i.Name)
		for _, a := range addrs {
			p, _ := a.Prefix(min(24, a.BitLen())) // the usual size, as the real one is not known here
			used = append(used, p)
		}
	}
	// The address plan decides about its networks itself, so use another one.
	for _, s := range model.Plan(c) {
		used = append(used, s.Net)
	}
	var choices [][3]byte
	for n := range 200 {
		choices = append(choices, [3]byte{10, byte(48 + n), 86})
	}
	for n := range 16 {
		choices = append(choices, [3]byte{172, byte(16 + n), 86})
	}
	for n := range 256 {
		choices = append(choices, [3]byte{192, 168, byte(255 - n)})
	}
	for _, b := range choices {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{b[0], b[1], b[2], 1}), 24)
		if !slices.ContainsFunc(used, p.Overlaps) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// freePort picks a UDP port that no tunnel and no port forward uses.
func freePort(c model.Config) int {
	c = model.Effective(c)
	for port := phonePort; port < 1<<16; port++ {
		tunnel := slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return model.Int(model.Wireguard(i).ListenPort) == port })
		forward := slices.ContainsFunc(c.DestinationNat, func(n api.DestinationNat) bool {
			return n.Protocol == api.DestinationNatProtocolUdp && model.Forwards(c, n, port)
		})
		if !tunnel && !forward {
			return port
		}
	}
	return phonePort // the check of the configuration says what is wrong
}
