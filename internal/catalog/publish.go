package catalog

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// webSuffix ends the names of what belongs to the published web page of an app.
const webSuffix = "-web"

// outside lists the zones where senders get another address, which is where the
// internet is.
func outside(c model.Config) map[string]bool {
	out := map[string]bool{}
	for _, n := range model.Effective(c).SourceNat {
		if !model.Bool(n.Disabled) && !model.Bool(n.Keep) {
			out[n.To] = true
		}
	}
	return out
}

// web tells where the web page of a is in its container.
func (a App) web() (port int, secure bool, err error) {
	w := a.Web
	if !strings.Contains(w, "{address}") {
		// The user says where it will be published, so it is the only port.
		n, err := strconv.Atoi(onlyPort(a))
		return n, false, err
	}
	u, err := url.Parse(strings.ReplaceAll(w, "{address}", "192.0.2.1"))
	if err != nil {
		return 0, false, errNoWeb
	}
	secure = u.Scheme == "https"
	if u.Port() == "" {
		return map[bool]int{true: 443, false: 80}[secure], secure, nil
	}
	port, err = strconv.Atoi(u.Port())
	return port, secure, err
}

// publish offers the web page of the app through the reverse proxy: to the internet at
// the addresses the firewall has there, and to zones inside at an address of its own,
// because the web interface of the firewall is at the others.
func publish(c *model.Config, a App, name, iface string, r api.PublishRequest, s Surroundings) ([]string, error) {
	port, secure, err := a.web()
	if err != nil {
		return nil, errNoWeb
	}
	host := strings.ToLower(strings.TrimSpace(r.HostName))
	if !model.HostName(host) || !strings.Contains(host, ".") {
		return nil, fmt.Errorf("%q is not a name to publish the app with, such as %s.example.com", r.HostName, a.Name)
	}
	if len(r.From) == 0 {
		return nil, fmt.Errorf("choose the zones that may open %s", host)
	}
	certificate := model.Str(r.Certificate)
	if certificate != "" && !slices.ContainsFunc(model.List(c.Certificates), func(x api.Certificate) bool { return x.Name == certificate }) {
		return nil, fmt.Errorf("there is no certificate %q", certificate)
	}
	pool := api.ServerPool{Name: name, Description: &a.Title, Servers: []api.PublishedServer{{Name: name, Address: name, Port: port}}}
	if !named(*c, name) {
		pool.Servers[0].Address = addressOf(*c, name)
	}
	if secure {
		// It has a certificate that it made itself.
		pool.ServerTls = model.Ptr(api.ServerPoolServerTlsNoVerify)
	}
	c.ServerPools = model.Ptr(append(slices.Clone(model.List(c.ServerPools)), pool))

	to := api.SendTo{Pool: &name, HostNames: &[]string{host}}
	service := "http"
	if certificate == "" {
		to.Mode = model.Ptr(api.SendToModeHttp)
	} else {
		service = "https"
		to.Mode, to.Certificate, to.RedirectHttp = model.Ptr(api.SendToModeHttps), &certificate, model.Ptr(true)
	}
	internet, at := outside(*c), ""
	for i, z := range r.From {
		if slices.Contains(r.From[:i], z) {
			continue
		}
		if !slices.ContainsFunc(c.Zones, func(x api.Zone) bool { return x.Name == z }) {
			return nil, fmt.Errorf("there is no zone %q", z)
		}
		p := api.Policy{Name: z + "-to-" + name + webSuffix, From: z, To: zoneOf(*c, iface), Action: api.PolicyActionAllow, Services: &[]string{service}, SendTo: model.Ptr(to)}
		if slices.ContainsFunc(c.Policies, func(x api.Policy) bool { return x.Name == p.Name }) {
			return nil, fmt.Errorf("there is already a policy %s", p.Name)
		}
		if !internet[z] {
			if at == "" {
				if at, err = webAddress(c, a, name, iface, host, s); err != nil {
					return nil, err
				}
			}
			p.Destinations = &[]string{at}
		}
		c.Policies = insert(*c, p)
	}
	notes := []string{}
	if at != "" {
		notes = append(notes, fmt.Sprintf("Devices that use the DNS of this firewall find %s by themselves.", host))
	}
	if slices.ContainsFunc(r.From, func(z string) bool { return internet[z] }) {
		notes = append(notes, fmt.Sprintf("For the internet, let %s lead to the internet address of this firewall at your DNS provider.", host))
	}
	return notes, nil
}

func addressOf(c model.Config, container string) string {
	for _, x := range model.Containers(c) {
		if x.Name == container {
			return x.Address
		}
	}
	return ""
}

// webAddress gives the firewall one more address on iface, where the proxy answers,
// and lets host lead there.
func webAddress(c *model.Config, a App, name, iface, host string, s Surroundings) (string, error) {
	e := model.Effective(*c)
	i, _ := model.FindInterface(e, iface)
	f, err := free(e, i, "", 1, s.Seen)
	if err != nil {
		return "", err
	}
	if i := slices.IndexFunc(model.List(c.Dns.Hosts), func(h api.DnsHost) bool { return strings.EqualFold(h.Name, host) }); i >= 0 {
		return "", fmt.Errorf("the name %s leads to %s already. Remove it from the DNS names first, or choose another", host, model.List(c.Dns.Hosts)[i].Address)
	}
	object, about := name+webSuffix, "Where the proxy answers for "+a.Title
	if note(c, object, about, iface, f[0]) != object {
		c.Addresses = append(slices.Clone(c.Addresses), api.Address{Name: object, Type: api.AddressTypeStatic, Description: &about, Values: &[]string{f[0].String()}})
	}
	answer(c, iface, f[0])
	c.Dns.Hosts = model.Ptr(append(slices.Clone(model.List(c.Dns.Hosts)), api.DnsHost{Name: host, Address: object}))
	return object, nil
}

// answer gives the firewall the address a on iface as well.
func answer(c *model.Config, iface string, a netip.Addr) {
	c.Interfaces = slices.Clone(c.Interfaces)
	for i, x := range c.Interfaces {
		if x.Name == iface {
			// Last, so that the firewall keeps using its own as the sender. With
			// /32 it also brings no second way to the network.
			c.Interfaces[i].Addresses = model.Ptr(append(slices.Clone(model.List(x.Addresses)), a.String()+"/32"))
		}
	}
}

// unpublish takes what publish added for the app called name out of c.
func unpublish(c *model.Config, name string) {
	c.Policies = slices.DeleteFunc(slices.Clone(c.Policies), func(p api.Policy) bool {
		// The zone in its name can have another name by now.
		return strings.HasSuffix(p.Name, "-to-"+name+webSuffix) && p.SendTo != nil && model.Str(p.SendTo.Pool) == name
	})
	object := name + webSuffix
	hosts := slices.DeleteFunc(slices.Clone(model.List(c.Dns.Hosts)), func(h api.DnsHost) bool { return h.Address == object })
	if c.Dns.Hosts = &hosts; len(hosts) == 0 {
		c.Dns.Hosts = nil
	}
	if slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return p.SendTo != nil && model.Str(p.SendTo.Pool) == name }) {
		return // somebody uses the servers for something else
	}
	pools := slices.DeleteFunc(slices.Clone(model.List(c.ServerPools)), func(x api.ServerPool) bool { return x.Name == name })
	if c.ServerPools = &pools; len(pools) == 0 {
		c.ServerPools = nil
	}
}

// publishedAt finds where the web page of the app called name is published.
func publishedAt(c model.Config, name string) string {
	for _, p := range c.Policies {
		if p.SendTo == nil || model.Str(p.SendTo.Pool) != name || model.Bool(p.Disabled) || p.Action != api.PolicyActionAllow {
			continue
		}
		for _, h := range model.List(p.SendTo.HostNames) {
			if !strings.Contains(h, "*") {
				return map[bool]string{true: "https://", false: "http://"}[model.Str(p.SendTo.Certificate) != ""] + h
			}
		}
	}
	return ""
}
