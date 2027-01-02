package engine

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/vpn"
)

// ErrNoVPN is returned for an interface that has no VPN clients.
var ErrNoVPN = errors.New("there is no such VPN interface for users in the draft")

// VPNError says why a client cannot be added.
type VPNError struct{ msg string }

func (e *VPNError) Error() string { return e.msg }

func vpnError(format string, args ...any) error { return &VPNError{fmt.Sprintf(format, args...)} }

// addVPNCertificate adds the certificate that IPsec clients check.
func (e *Engine) addVPNCertificate(c model.Config, r *render.Rendered) {
	for _, i := range c.Interfaces {
		if i.Type != api.InterfaceTypeIpsec || !model.ForUsers(i) {
			continue
		}
		s := model.Ipsec(i)
		chain, key := e.chosenCertificate(c, model.Str(s.Certificate))
		if len(chain) == 0 {
			cert, own, err := vpn.ServerCertificate(e.dir, "vpn-server.pem", model.Str(s.ServerName))
			if err != nil {
				slog.Error("the VPN has no certificate", "error", err)
				continue
			}
			chain, key = []string{string(cert)}, string(own)
		}
		r.Files[render.IPsecCert] = render.File{Content: chain[0], Mode: 0o644}
		r.Files[render.IPsecKey] = render.File{Content: key, Mode: 0o600}
		for n, issuer := range chain[1:] {
			r.Files[fmt.Sprintf("%s/%s%d.pem", render.IPsecIssuers, render.IPsecPrefix, n+1)] = render.File{Content: issuer, Mode: 0o644}
		}
	}
}

// chosenCertificate returns the certificate that a setting names, with those of its
// issuers, and the key. There is nothing until the authority issued it.
func (e *Engine) chosenCertificate(c model.Config, name string) (chain []string, key string) {
	x, ok := model.CertificateNamed(c, name)
	if !ok {
		return nil, ""
	}
	b, err := os.ReadFile(e.path("certificates/" + model.CertificateID(c, x) + ".pem"))
	if err != nil || certs.StandIn(b) {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Error("a chosen certificate is missing", "certificate", name, "error", err)
		}
		return nil, ""
	}
	for p, rest := pem.Decode(b); p != nil; p, rest = pem.Decode(rest) {
		if t := string(pem.EncodeToMemory(p)); p.Type == "CERTIFICATE" {
			chain = append(chain, t)
		} else {
			key = t
		}
	}
	return chain, key
}

// ClientCertificate reads a certificate of the configuration, for showing it to a server.
func (e *Engine) ClientCertificate(c model.Config, name string) (tls.Certificate, error) {
	chain, key := e.chosenCertificate(c, name)
	if len(chain) == 0 {
		return tls.Certificate{}, errors.New("the certificate " + name + " is not there yet")
	}
	return tls.X509KeyPair([]byte(strings.Join(chain, "")), []byte(key))
}

// addRadiusCertificate adds the certificate that devices check before they send
// a password. The authority comes with it, because some devices only offer to
// trust one that they are shown.
func (e *Engine) addRadiusCertificate(c model.Config, r *render.Rendered) {
	if !model.RadiusOn(c) {
		return
	}
	if chain, key := e.chosenCertificate(c, model.Str(model.RadiusSettings(c).Certificate)); len(chain) > 0 {
		r.Files[render.RadiusCert] = render.File{Content: strings.Join(chain, ""), Mode: 0o600}
		r.Files[render.RadiusKey] = render.File{Content: key, Mode: 0o600}
		return
	}
	cert, key, err := vpn.ServerCertificate(e.dir, "radius-server.pem", model.RadiusServer)
	var ca []byte
	if err == nil {
		ca, err = vpn.CA(e.dir)
	}
	if err != nil {
		slog.Error("the RADIUS server has no certificate", "error", err)
		return
	}
	r.Files[render.RadiusCert] = render.File{Content: string(cert) + string(ca), Mode: 0o600}
	r.Files[render.RadiusKey] = render.File{Content: string(key), Mode: 0o600}
}

// addTimeCertificate adds the certificate for encrypted requests for the time.
// The time service cannot read the place where certificates are kept.
func (e *Engine) addTimeCertificate(c model.Config, r *render.Rendered) {
	for _, x := range model.Items(c.Certificates) {
		if x.Name != model.Str(c.Ntp.Certificate) {
			continue
		}
		b, err := os.ReadFile(e.path("certificates/" + model.CertificateID(c, x) + ".pem"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Error("the time service has no certificate", "error", err)
		}
		render.TimeEncrypted(r, c, b)
	}
}

// VPNCertificate is what IPsec clients must trust.
func (e *Engine) VPNCertificate() ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return vpn.CA(e.dir)
}

// AddVPNClient adds a client to a VPN interface in the draft. The answer has
// the only copy of the private key of a WireGuard or OpenVPN client.
func (e *Engine) AddVPNClient(name string, req api.VpnClientRequest) (api.VpnClient, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := model.Clone(e.draft.Config)
	n := slices.IndexFunc(c.Interfaces, func(i api.Interface) bool { return i.Name == name })
	if n < 0 {
		return api.VpnClient{}, ErrNoVPN
	}
	i := &c.Interfaces[n]
	var out api.VpnClient
	var err error
	switch {
	case i.Type == api.InterfaceTypeWireguard:
		out, err = addWireguardClient(c, i, req)
	case i.Type == api.InterfaceTypeIpsec && model.ForUsers(*i):
		out, err = addIPsecClient(i, req)
	case model.OpenvpnServes(*i):
		out, err = e.addOpenvpnClient(c, i, req)
	default:
		err = ErrNoVPN
	}
	if err != nil {
		return api.VpnClient{}, err
	}
	// Only what this client brings in counts. Other problems are in the draft.
	for _, p := range model.Validate(c) {
		if len(p.Path) > 4 && p.Path[1] == name && p.Path[4] == req.Name {
			return api.VpnClient{}, Problems{p}
		}
	}
	return out, e.saveDraft(c)
}

func addIPsecClient(i *api.Interface, req api.VpnClientRequest) (api.VpnClient, error) {
	clients := model.Clients(*i)
	if slices.ContainsFunc(clients, func(c api.IpsecClient) bool { return c.Name == req.Name }) {
		return api.VpnClient{}, vpnError("There is already a client named %s", req.Name)
	}
	password := model.NewPassword()
	clients = append(clients, api.IpsecClient{Name: req.Name, User: req.User, Expires: req.Expires, Password: &password})
	i.Ipsec.Clients = &clients
	return api.VpnClient{Name: req.Name, Server: i.Ipsec.ServerName, Username: &req.Name, Password: &password}, nil
}

func addWireguardClient(c model.Config, i *api.Interface, req api.VpnClientRequest) (api.VpnClient, error) {
	w := model.Wireguard(*i)
	peers := model.Peers(*i)
	if slices.ContainsFunc(peers, func(p api.WireguardPeer) bool { return p.Name == req.Name }) {
		return api.VpnClient{}, vpnError("There is already a peer named %s", req.Name)
	}
	if w.ListenPort == nil || model.Str(w.PublicAddress) == "" {
		return api.VpnClient{}, vpnError("Clients need to know where to connect. Set the listen port and the public address of %s first", i.Name)
	}
	addrs, own, err := newAddresses(c, *i, usedBy(*i))
	if err != nil {
		return api.VpnClient{}, err
	}
	private, shared := model.NewWireguardKey(), model.NewWireguardKey() // a shared key is any 32 random bytes
	peers = append(peers, api.WireguardPeer{Name: req.Name, User: req.User, Expires: req.Expires, PublicKey: model.WireguardPublic(private), PresharedKey: &shared, Networks: &addrs})
	i.Wireguard.Peers = &peers

	dns := model.List(w.ClientDns)
	if len(dns) == 0 && slices.Contains(render.AccessPorts(c, api.ZoneAccessDns), i.Name) {
		dns = own
	}
	networks := slices.Clone(model.List(w.ClientNetworks))
	if len(networks) == 0 {
		networks = []string{"0.0.0.0/0", "::/0"}
	} else {
		for _, d := range dns {
			a, err := netip.ParseAddr(d)
			if err == nil && !slices.ContainsFunc(networks, func(n string) bool { p, err := netip.ParsePrefix(n); return err == nil && p.Contains(a) }) {
				networks = append(networks, netip.PrefixFrom(a, a.BitLen()).String())
			}
		}
	}
	host := *w.PublicAddress
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\n", private, strings.Join(addrs, ", "))
	if len(dns) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	if m := render.TunnelMTU(c, *i); m != 1420 {
		fmt.Fprintf(&b, "MTU = %d\n", m)
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\nEndpoint = %s:%d\nPersistentKeepalive = 25\n",
		model.WireguardPublic(model.Str(w.PrivateKey)), shared, strings.Join(networks, ", "), host, *w.ListenPort)
	return api.VpnClient{Name: req.Name, Address: model.Ptr(strings.Join(addrs, ", ")), Config: model.Ptr(b.String())}, nil
}

// usedBy lists what the peers and clients of i have already.
func usedBy(i api.Interface) []string {
	var out []string
	for _, p := range model.Peers(i) {
		out = append(out, model.List(p.Networks)...)
	}
	for _, cl := range model.OpenvpnClients(i) {
		for _, a := range model.List(cl.Addresses) {
			if x, err := netip.ParseAddr(a); err == nil {
				out = append(out, netip.PrefixFrom(x, x.BitLen()).String())
			}
		}
	}
	return out
}

// newAddresses gives a new client one free address of each network of the tunnel i.
// own are those of the firewall there.
func newAddresses(c model.Config, i api.Interface, used []string) (addrs, own []string, err error) {
	filled := model.Effective(c)
	at, _ := model.FindInterface(filled, i.Name)
	vrf := model.VrfOf(c)[i.Name]
	for _, a := range model.List(at.Addresses) {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			continue
		}
		free, ok := freeAddress(p, used, model.PlanTaken(filled, vrf, p))
		if !ok {
			return nil, nil, vpnError("The network %s has no free address left", p.Masked())
		}
		addrs = append(addrs, netip.PrefixFrom(free, free.BitLen()).String())
		own = append(own, p.Addr().String())
	}
	if len(addrs) == 0 {
		return nil, nil, vpnError("Give %s an address first, such as 10.8.0.1/24. Clients get theirs from the same network", i.Name)
	}
	return addrs, own, nil
}

// freeAddress finds the lowest address in the network of own that is not in used
// and that the address plan does not keep.
func freeAddress(own netip.Prefix, used []string, planned []ipset.Range) (netip.Addr, bool) {
	var taken []netip.Prefix
	for _, n := range used {
		if x, err := netip.ParsePrefix(n); err == nil && x.Bits() > 0 && x != own.Masked() {
			taken = append(taken, x)
		}
	}
	a := own.Masked().Addr()
	if own.Bits() < own.Addr().BitLen()-1 {
		a = a.Next() // the first one names the network
	}
	for tries := 0; own.Contains(a) && tries < 1<<17; a, tries = a.Next(), tries+1 {
		if i := slices.IndexFunc(planned, func(r ipset.Range) bool { return !a.Less(r.From) && !r.To.Less(a) }); i >= 0 {
			a = planned[i].To
			continue
		}
		last := a.Is4() && own.Bits() < 31 && !own.Contains(a.Next()) // broadcast
		if a != own.Addr() && !last && !slices.ContainsFunc(taken, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return a, true
		}
	}
	return netip.Addr{}, false
}
