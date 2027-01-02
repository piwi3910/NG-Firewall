package model

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Publisher reports whether an interface of the type t leads to a program that
// publishes services on the cloud or the server of others.
func Publisher(t api.InterfaceType) bool {
	return t == api.InterfaceTypeCloudflared || t == api.InterfaceTypePangolin || t == api.InterfaceTypeNgrok
}

// Joined reports whether an interface of the type t is the membership in an
// overlay network whose controller gives out the addresses and routes.
func Joined(t api.InterfaceType) bool {
	return t == api.InterfaceTypeTailscale || t == api.InterfaceTypeZerotier
}

// Zerotier returns the ZeroTier settings of i, never nil.
func Zerotier(i api.Interface) api.ZerotierSettings {
	if i.Zerotier == nil {
		return api.ZerotierSettings{}
	}
	return *i.Zerotier
}

// Pangolin returns the settings of a Pangolin site, never nil.
func Pangolin(i api.Interface) api.PangolinSettings {
	if i.Pangolin == nil {
		return api.PangolinSettings{}
	}
	return *i.Pangolin
}

// Ngrok returns the settings of an ngrok agent, never nil.
func Ngrok(i api.Interface) api.NgrokSettings {
	if i.Ngrok == nil {
		return api.NgrokSettings{}
	}
	return *i.Ngrok
}

// NgrokEndpoints returns the services that an ngrok agent publishes.
func NgrokEndpoints(i api.Interface) []api.NgrokEndpoint {
	if e := Ngrok(i).Endpoints; e != nil {
		return *e
	}
	return nil
}

// NgrokProtocol is how ngrok passes the traffic of an endpoint on.
func NgrokProtocol(e api.NgrokEndpoint) api.NgrokEndpointProtocol {
	if e.Protocol == nil {
		return api.NgrokEndpointProtocolHttp
	}
	return *e.Protocol
}

// ZerotierPort is the UDP port that other ZeroTier nodes connect to.
const ZerotierPort = 9993

// PublisherAddress is the address of the program behind the interface i: the
// one after that of the firewall, or before it at the end of the network.
func PublisherAddress(i api.Interface) (own, program netip.Prefix, ok bool) {
	l := List(i.Addresses)
	if len(l) != 1 {
		return own, program, false
	}
	own, err := netip.ParsePrefix(l[0])
	if err != nil || !own.Addr().Is4() || own.Bits() > 30 {
		return own, program, false
	}
	a := own.Addr().Next()
	if !own.Contains(a) || !own.Contains(a.Next()) { // the last one is for broadcasts
		a = own.Addr().Prev()
	}
	return own, netip.PrefixFrom(a, own.Bits()), true
}

var (
	zerotierRE = regexp.MustCompile(`^[0-9a-f]{16}$`)
	siteIDRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)
	siteKeyRE  = regexp.MustCompile(`^[\x21-\x7e]{8,200}$`)
	ngrokRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,200}$`)
)

// publisher checks what all interfaces with a program behind them need.
func (v *checker) publisher(i api.Interface, service string) {
	if _, _, ok := PublisherAddress(i); !ok || i.Mode != api.InterfaceModeStatic {
		v.add([]string{"interfaces", i.Name, "addresses"}, "Give it one unused IPv4 address with room for a second one, such as 10.255.77.1/30")
	}
	for _, z := range v.c.Zones {
		if slices.Contains(z.Interfaces, i.Name) && !slices.Contains(List(z.Access), api.ZoneAccessDns) {
			v.add([]string{"zones", z.Name, "access"}, "Give this zone access to dns. %s needs it to find %s", i.Name, service)
		}
	}
}

// joined checks what all memberships need.
func (v *checker) joined(i api.Interface, service string) {
	if i.Mode != api.InterfaceModeNone || len(List(i.Addresses)) > 0 {
		v.add([]string{"interfaces", i.Name, "mode"}, "Set the mode to none. The %s network assigns the address", service)
	}
	if i.Mtu != nil {
		v.add([]string{"interfaces", i.Name, "mtu"}, "%s chooses the MTU itself", service)
	}
}

func (v *checker) pangolin(i api.Interface) {
	v.publisher(i, "the Pangolin server")
	p := Pangolin(i)
	at := func(f string) []string { return []string{"interfaces", i.Name, "pangolin", f} }
	// The secret goes there, so never without TLS.
	if u, err := url.Parse(Str(p.Endpoint)); err != nil || u.Scheme != "https" || !HostOrAddress(u.Hostname()) || !portOrNone(u) || !onlyHost(u) {
		v.add(at("endpoint"), "Enter the address of the Pangolin server, such as https://pangolin.example.com")
	}
	if !siteIDRE.MatchString(Str(p.SiteId)) {
		v.add(at("siteId"), "Enter the Newt ID that Pangolin shows when it creates a site")
	}
	if !siteKeyRE.MatchString(Str(p.Secret)) {
		v.add(at("secret"), "Enter the secret that Pangolin shows when it creates a site")
	}
}

func (v *checker) ngrok(i api.Interface) {
	v.publisher(i, "ngrok")
	at := func(f ...string) []string { return append([]string{"interfaces", i.Name, "ngrok"}, f...) }
	if !ngrokRE.MatchString(Str(Ngrok(i).Authtoken)) {
		v.add(at("authtoken"), "Enter the authtoken that the ngrok dashboard shows")
	}
	names, urls := map[string]bool{}, map[string]string{}
	for _, e := range NgrokEndpoints(i) {
		p := func(f ...string) []string { return at(append([]string{"endpoints", e.Name}, f...)...) }
		if !nameRE.MatchString(e.Name) {
			v.add(p(), "%q is not a valid name. %s", e.Name, nameRule)
		}
		if names[e.Name] {
			v.add(p(), "%q is used twice", e.Name)
		}
		names[e.Name] = true
		if !HostOrAddress(e.Address) {
			v.add(p("address"), "Enter the host name or IP address of the server")
		}
		if e.Port < 1 || e.Port > 65535 {
			v.add(p("port"), "The port must be between 1 and 65535")
		}
		if !NgrokProtocol(e).Valid() {
			v.add(p("protocol"), "%q is not a protocol that ngrok knows", NgrokProtocol(e))
			continue
		}
		if u := Str(e.Url); u != "" {
			if why := ngrokURL(u, NgrokProtocol(e)); why != "" {
				v.add(p("url"), "%s", why)
			} else if other, dup := urls[strings.ToLower(u)]; dup {
				v.add(p("url"), "%s has the same address", other)
			}
			urls[strings.ToLower(u)] = e.Name
		}
	}
}

// ngrokURL says what is wrong with the public address of an endpoint.
func ngrokURL(s string, protocol api.NgrokEndpointProtocol) string {
	schemes, example := []string{"https", "http"}, "https://shop.example.com"
	switch protocol {
	case api.NgrokEndpointProtocolTcp:
		schemes, example = []string{"tcp"}, "tcp://1.tcp.ngrok.io:12345"
	case api.NgrokEndpointProtocolTls:
		schemes, example = []string{"tls"}, "tls://shop.example.com"
	}
	u, err := url.Parse(s)
	if err != nil || !slices.Contains(schemes, u.Scheme) || !HostName(strings.TrimPrefix(u.Hostname(), "*.")) || !portOrNone(u) || !onlyHost(u) ||
		protocol == api.NgrokEndpointProtocolTcp && u.Port() == "" {
		return "Enter an address such as " + example + ", or leave it empty"
	}
	return ""
}

// onlyHost reports whether an address has nothing after or before its host.
func onlyHost(u *url.URL) bool {
	return u.User == nil && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" && u.Opaque == ""
}

func portOrNone(u *url.URL) bool {
	if u.Port() == "" {
		return !strings.HasSuffix(u.Host, ":")
	}
	n, err := strconv.Atoi(u.Port())
	return err == nil && n > 0 && n < 65536
}

func (v *checker) zerotier(i api.Interface, joined map[string]string, route func(netip.Prefix, api.Interface, []string)) {
	v.joined(i, "ZeroTier")
	z := Zerotier(i)
	at := func(f string) []string { return []string{"interfaces", i.Name, "zerotier", f} }
	id := Str(z.NetworkId)
	if !zerotierRE.MatchString(id) {
		v.add(at("networkId"), "Enter the network ID, 16 characters from 0 to 9 and a to f")
	} else if other, dup := joined[id]; dup {
		v.add(at("networkId"), "%s is already a member of this network", other)
	}
	joined[id] = i.Name
	if len(List(z.Networks)) == 0 {
		v.add(at("networks"), "Add the managed routes of the network, such as 10.147.17.0/24")
	}
	// The service reads no more than that, and would accept everything instead.
	if len(strings.Join(List(z.Networks), ",")) > 900 {
		v.add(at("networks"), "This is too much for ZeroTier. Use fewer and larger networks")
	}
	for _, n := range v.networks(List(z.Networks), at("networks")) {
		if n.Bits() == 0 {
			v.add(at("networks"), "%s is every address. Name the networks behind ZeroTier", n)
		}
		route(n, i, at("networks"))
	}
}
