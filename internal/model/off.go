package model

import (
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// Whoever turns something off keeps it in the configuration and loses what it does.
// Policies and much else are off where they are used. The entries here are missing in
// what Effective returns, as if somebody had deleted them, so no feature can forget to
// look. An interface is different: too much names it, and a port without a cable is
// something that every feature copes with already. So it stays, and is down, see InterfaceOff.

// withoutOff returns c without the entries that are off. It leaves c alone.
func withoutOff(c Config) Config {
	off := func(l []api.Route) []api.Route { return on(l, func(x api.Route) *bool { return x.Disabled }) }
	c.Routes = off(c.Routes)
	c.Routing = routingOn(c.Routing)
	if c.Vrfs != nil {
		c.Vrfs = Ptr(slices.Clone(*c.Vrfs))
		for i := range *c.Vrfs {
			x := &(*c.Vrfs)[i]
			if x.Routes != nil {
				x.Routes = Ptr(off(*x.Routes))
			}
			x.Routing = routingOn(x.Routing)
		}
	}
	c.Dhcp = slices.Clone(on(c.Dhcp, func(x api.DhcpServer) *bool { return x.Disabled }))
	for i := range c.Dhcp {
		d := &c.Dhcp[i]
		d.Reservations = listOn(d.Reservations, func(x api.Reservation) *bool { return x.Disabled })
		if d.Reservations != nil {
			d.Reservations = Ptr(slices.Clone(*d.Reservations))
			for n := range *d.Reservations {
				r := &(*d.Reservations)[n]
				r.Options = listOn(r.Options, func(x api.DhcpOption) *bool { return x.Disabled })
			}
		}
		d.Options = listOn(d.Options, func(x api.DhcpOption) *bool { return x.Disabled })
	}
	c.DhcpRelay = listOn(c.DhcpRelay, func(x api.DhcpRelay) *bool { return x.Disabled })
	c.Dns.Hosts = listOn(c.Dns.Hosts, func(x api.DnsHost) *bool { return x.Disabled })
	c.Dns.EncryptedForwarders = listOn(c.Dns.EncryptedForwarders, func(x api.EncryptedForwarder) *bool { return x.Disabled })
	c.Dns.Domains = listOn(c.Dns.Domains, func(x api.ForwardDomain) *bool { return x.Disabled })
	c.RadiusClients = listOn(c.RadiusClients, func(x api.RadiusClient) *bool { return x.Disabled })
	if c.Sdwan != nil {
		c.Sdwan = Ptr(*c.Sdwan)
		c.Sdwan.Lines = listOn(c.Sdwan.Lines, func(x api.SdwanLine) *bool { return x.Disabled })
		c.Sdwan.Sites = listOn(c.Sdwan.Sites, func(x api.SdwanSite) *bool { return x.Disabled })
		c.Sdwan.Steering = listOn(c.Sdwan.Steering, func(x api.SdwanSteering) *bool { return x.Disabled })
	}
	if c.Ips != nil {
		c.Ips = Ptr(*c.Ips)
		c.Ips.Sources = listOn(c.Ips.Sources, func(x api.IpsSource) *bool { return x.Disabled })
		c.Ips.Exceptions = listOn(c.Ips.Exceptions, func(x api.IpsException) *bool { return x.Disabled })
		c.Ips.Categories = listOn(c.Ips.Categories, func(x api.IpsCategory) *bool { return x.Disabled })
	}
	if c.ThreatBlocking != nil {
		c.ThreatBlocking = Ptr(*c.ThreatBlocking)
		c.ThreatBlocking.Overrides = listOn(c.ThreatBlocking.Overrides, func(x api.ThreatOverride) *bool { return x.Disabled })
	}
	if c.DnsFilter != nil {
		c.DnsFilter = Ptr(*c.DnsFilter)
		c.DnsFilter.Rewrites = listOn(c.DnsFilter.Rewrites, func(x api.DnsRewrite) *bool { return x.Disabled })
		c.DnsFilter.ForwardZones = listOn(c.DnsFilter.ForwardZones, func(x api.DnsForwardZone) *bool { return x.Disabled })
	}
	if c.AiGateway != nil {
		c.AiGateway = Ptr(*c.AiGateway)
		c.AiGateway.Models = listOn(c.AiGateway.Models, func(x api.AiModel) *bool { return x.Disabled })
		c.AiGateway.Providers = listOn(c.AiGateway.Providers, func(x api.AiProvider) *bool { return x.Disabled })
	}
	if c.Telemetry != nil && c.Telemetry.Snmp != nil {
		c.Telemetry = Ptr(*c.Telemetry)
		c.Telemetry.Snmp = Ptr(*c.Telemetry.Snmp)
		c.Telemetry.Snmp.Users = listOn(c.Telemetry.Snmp.Users, func(x api.SnmpUser) *bool { return x.Disabled })
	}
	exception := func(x api.WebFirewallRuleException) *bool { return x.Disabled }
	if c.WebFirewall != nil && c.WebFirewall.Profiles != nil {
		c.WebFirewall = Ptr(*c.WebFirewall)
		c.WebFirewall.Profiles = Ptr(slices.Clone(*c.WebFirewall.Profiles))
		for i := range *c.WebFirewall.Profiles {
			p := &(*c.WebFirewall.Profiles)[i]
			p.Exceptions = listOn(p.Exceptions, exception)
		}
	}
	if c.PublishedServices != nil {
		c.PublishedServices = Ptr(slices.Clone(*c.PublishedServices))
		for i := range *c.PublishedServices {
			if s := &(*c.PublishedServices)[i]; s.Protection != nil {
				s.Protection = Ptr(*s.Protection)
				s.Protection.Exceptions = listOn(s.Protection.Exceptions, exception)
			}
		}
	}
	c.Users = slices.Clone(c.Users)
	for i := range c.Users {
		u := &c.Users[i]
		u.Tokens = listOn(u.Tokens, func(x api.Token) *bool { return x.Disabled })
		u.SshKeys = listOn(u.SshKeys, func(x api.SshKey) *bool { return x.Disabled })
	}
	return c
}

func routingOn(r *api.Routing) *api.Routing {
	if r == nil {
		return nil
	}
	r = Ptr(*r)
	if r.Ospf != nil {
		r.Ospf = Ptr(*r.Ospf)
		r.Ospf.Interfaces = listOn(r.Ospf.Interfaces, func(x api.OspfInterface) *bool { return x.Disabled })
	}
	if r.Isis != nil {
		r.Isis = Ptr(*r.Isis)
		r.Isis.Interfaces = listOn(r.Isis.Interfaces, func(x api.IsisInterface) *bool { return x.Disabled })
	}
	if r.Rip != nil {
		r.Rip = Ptr(*r.Rip)
		r.Rip.Interfaces = listOn(r.Rip.Interfaces, func(x api.RipInterface) *bool { return x.Disabled })
	}
	return r
}

// on returns the entries that are not off, and l itself if that is all of them.
func on[T any](l []T, off func(T) *bool) []T {
	isOff := func(x T) bool { return Bool(off(x)) }
	if !slices.ContainsFunc(l, isOff) {
		return l
	}
	return slices.DeleteFunc(slices.Clone(l), isOff)
}

func listOn[T any](l *[]T, off func(T) *bool) *[]T {
	if l == nil {
		return nil
	}
	return Ptr(on(*l, off))
}

// InterfaceOff reports whether an interface is off, by itself or because what carries
// it is: the port of a VLAN or of a PPPoE connection, or the card of a Wi-Fi network.
func InterfaceOff(c Config, name string) bool {
	for range len(c.Interfaces) { // one can be on top of itself until Validate says so
		i, ok := FindInterface(c, name)
		if !ok {
			return false
		}
		if Bool(i.Disabled) {
			return true
		}
		if name = Str(i.Parent); name == "" {
			return false
		}
	}
	return false
}

// switchedOff names the entries that are off.
func switchedOff(c Config) map[string]bool {
	off := map[string]bool{}
	var walk func(n *schema.Node, m map[string]any)
	walk = func(n *schema.Node, m map[string]any) {
		for _, x := range n.Children {
			switch x.Kind {
			case schema.Object:
				if v, ok := m[x.JSON].(map[string]any); ok {
					walk(x, v)
				}
			case schema.Collection:
				for _, e := range entries(x, m[x.JSON]) {
					if e.value["disabled"] == true {
						off[e.key] = true
					}
					walk(x, e.value)
				}
			}
		}
	}
	walk(schema.Root, toMap(c))
	return off
}

// becauseOff says of something that is off that it is, instead of that there is no such thing.
func becauseOff(message string, off map[string]bool) string {
	rest, ok := strings.CutPrefix(message, "There is no ")
	what, name, named := strings.Cut(rest, " named ")
	if name = strings.Trim(name, `"`); ok && named && off[name] {
		return fmt.Sprintf("The %s %s is turned off. Turn it on, or choose another", what, name)
	}
	return message
}
