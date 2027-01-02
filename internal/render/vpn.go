package render

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// Where the IPsec files go. Debian only lets swanctl read below /etc/swanctl.
const (
	SwanctlDir   = "/etc/swanctl"
	IPsecDir     = SwanctlDir + "/conf.d"
	IPsecPrefix  = "kvguard-"
	IPsecClients = IPsecDir + "/kvguard-clients.conf"
	IPsecCert    = SwanctlDir + "/x509/kvguard-vpn.pem"
	IPsecKey     = SwanctlDir + "/private/kvguard-vpn.pem"
	// IPsecIssuers has the certificates between that of the VPN and its authority.
	IPsecIssuers = SwanctlDir + "/x509ca"
	IPsecUnit    = "kvguard-ipsec.service"
)

// Files of the Tailscale service.
const (
	TailscaleUnit = "kvguard-tailscale.service"
	TailscaleFile = GeneratedDir + "/tailscale.json"
	TailscaleEnv  = GeneratedDir + "/tailscale.env"
)

// Files of the Cloudflare Tunnel.
const (
	CloudflaredUnit  = "kvguard-cloudflared.service"
	CloudflaredNet   = "kvguard-cloudflared-net.service"
	CloudflaredToken = GeneratedDir + "/cloudflared.token"
	CloudflaredDNS   = GeneratedDir + "/cloudflared.resolv"
	CloudflaredEnv   = GeneratedDir + "/cloudflared.env"
	CloudflaredPort  = 20241 // tells its state
)

// VPN is what tunnels need besides files.
type VPN struct {
	Wireguard []string // interface names
	// IPsec has the connections, named after their interface.
	IPsec []string
	Users string // the connection for users, or nothing
	// Clients maps the name of an IPsec client to its part of IPsecClients.
	Clients map[string]string
}

// WireguardFile is the file for the tunnel with the given interface name.
func WireguardFile(name string) string { return GeneratedDir + "/wireguard-" + name + ".conf" }

// IPsecFile is the file for the connection with the given interface name.
func IPsecFile(name string) string { return IPsecDir + "/" + IPsecPrefix + "if-" + name + ".conf" }

// TunnelMTU is the packet size that fits in a tunnel over the internet.
func TunnelMTU(c model.Config, i api.Interface) int {
	switch {
	case i.Mtu != nil:
		return *i.Mtu
	case i.Type == api.InterfaceTypeIpsec:
		return 1400
	case model.OpenvpnClientOf(i): // what servers expect
		return 1500
	case slices.ContainsFunc(c.Interfaces, func(o api.Interface) bool { return o.Type == api.InterfaceTypePppoe }):
		return 1412
	}
	return 1420
}

// Without takes the VPN of an interface away, because another member of the
// cluster runs it. A WireGuard interface stays, but talks to nobody.
func (r *Rendered) Without(name string) {
	if f, ok := r.Files[WireguardFile(name)]; ok {
		f.Content, _, _ = strings.Cut(f.Content, "\n[Peer]")
		r.Files[WireguardFile(name)] = f
	}
	if !slices.Contains(r.VPN.IPsec, name) {
		return
	}
	delete(r.Files, IPsecFile(name))
	r.VPN.IPsec = slices.DeleteFunc(slices.Clone(r.VPN.IPsec), func(n string) bool { return n == name })
	if r.VPN.Users == name {
		delete(r.Files, IPsecClients)
		r.VPN.Users, r.VPN.Clients = "", map[string]string{}
	}
	if len(r.VPN.IPsec) == 0 {
		r.Units = slices.DeleteFunc(r.Units, func(u Unit) bool { return u.Name == IPsecUnit })
	}
}

func vpn(r *Rendered, c model.Config, _ objects.Contents) {
	r.VPN.Clients = map[string]string{}
	for _, i := range c.Interfaces {
		switch {
		case i.Type == api.InterfaceTypeCloudflared:
			own, program, ok := model.PublisherAddress(i)
			if !ok {
				continue
			}
			r.Files[CloudflaredToken] = File{Content: model.Str(model.Cloudflared(i).Token), Mode: 0o600}
			r.Files[CloudflaredDNS] = File{Content: header + "nameserver " + own.Addr().String() + "\n", Mode: 0o644}
			r.Files[CloudflaredEnv] = File{Content: fmt.Sprintf("%sINTERFACE=%s\nOWN=%s\nPROGRAM=%s\nSTATE=%s:%d\n", header, i.Name, own, program, program.Addr(), CloudflaredPort), Mode: 0o644}
			r.Units = append(r.Units,
				Unit{Name: CloudflaredNet, Files: []string{CloudflaredEnv}, Interface: i.Name},
				Unit{Name: CloudflaredUnit, Files: []string{CloudflaredToken, CloudflaredDNS, CloudflaredEnv}, Interface: i.Name})
		case i.Type == api.InterfaceTypeTailscale:
			r.Files[TailscaleFile] = File{Content: tailscale(c, i), Mode: 0o600}
			r.Files[TailscaleEnv] = File{Content: fmt.Sprintf("%sINTERFACE=%s\nPORT=%d\n", header, i.Name, model.TailscalePort), Mode: 0o644}
			r.Units = append(r.Units, Unit{Name: TailscaleUnit, Files: []string{TailscaleFile, TailscaleEnv}, Interface: i.Name})
		case i.Type == api.InterfaceTypeWireguard:
			r.VPN.Wireguard = append(r.VPN.Wireguard, i.Name)
			r.Files[WireguardFile(i.Name)] = File{Content: wireguard(c, i), Mode: 0o600}
		case i.Type == api.InterfaceTypeIpsec && model.ForUsers(i):
			r.VPN.IPsec, r.VPN.Users = append(r.VPN.IPsec, i.Name), i.Name
			r.Files[IPsecFile(i.Name)] = File{Content: ipsecUsers(i), Mode: 0o600}
			var b strings.Builder
			b.WriteString(header + "secrets {\n")
			for _, cl := range model.Clients(i) {
				if !model.MayConnect(c, cl.Disabled, cl.Expires, cl.User) {
					continue
				}
				s := fmt.Sprintf("  eap-%s {\n    id = %s\n    secret = %s\n  }\n", cl.Name, confQuote(cl.Name), confQuote(model.Str(cl.Password)))
				r.VPN.Clients[cl.Name] = s
				b.WriteString(s)
			}
			b.WriteString("}\n")
			r.Files[IPsecClients] = File{Content: b.String(), Mode: 0o600}
		case i.Type == api.InterfaceTypeIpsec:
			r.VPN.IPsec = append(r.VPN.IPsec, i.Name)
			r.Files[IPsecFile(i.Name)] = File{Content: ipsecSite(i), Mode: 0o600}
		}
	}
	if len(r.VPN.IPsec) > 0 {
		r.Units = append(r.Units, Unit{Name: IPsecUnit})
	}
}

// vpnInput opens the ports of the tunnels. Both protocols stay silent towards
// senders they do not know.
func vpnInput(c model.Config) []string {
	var out []string
	sources, anywhere := []string{}, false
	ipsec := false
	for _, i := range c.Interfaces {
		switch i.Type {
		case api.InterfaceTypeTailscale:
			out = append(out, fmt.Sprintf("udp dport %d accept", model.TailscalePort))
		case api.InterfaceTypeZerotier:
			if rule := fmt.Sprintf("udp dport %d accept", model.ZerotierPort); !slices.Contains(out, rule) {
				out = append(out, rule)
			}
		case api.InterfaceTypeWireguard:
			if p := model.Wireguard(i).ListenPort; p != nil {
				out = append(out, fmt.Sprintf("udp dport %d accept", *p))
			}
		case api.InterfaceTypeOpenvpn:
			if s := model.Openvpn(i); model.OpenvpnServes(i) {
				protocol := "udp"
				if model.OpenvpnTCP(s) {
					protocol = "tcp"
				}
				out = append(out, fmt.Sprintf("%s dport %d accept", protocol, model.OpenvpnListens(s)))
			}
		case api.InterfaceTypeIpsec:
			ipsec = true
			a, err := netip.ParseAddr(model.Str(model.Ipsec(i).RemoteAddress))
			if err != nil {
				anywhere = true
			} else {
				sources = append(sources, a.String())
			}
		}
	}
	if !ipsec {
		return out
	}
	match := []string{""}
	if !anywhere {
		match = nil
		for _, v4 := range []bool{true, false} {
			fam := slices.DeleteFunc(slices.Clone(sources), func(s string) bool { return netip.MustParseAddr(s).Is4() != v4 })
			slices.Sort(fam)
			if fam = slices.Compact(fam); len(fam) > 0 {
				ip := "ip6"
				if v4 {
					ip = "ip"
				}
				match = append(match, fmt.Sprintf("%s saddr { %s } ", ip, strings.Join(fam, ", ")))
			}
		}
	}
	for _, m := range match {
		out = append(out, m+"udp dport { 500, 4500 } accept", m+"meta l4proto esp accept")
	}
	return out
}

func wireguard(c model.Config, i api.Interface) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w := model.Wireguard(i)
	b.WriteString(header)
	p("[Interface]\nPrivateKey = %s\nListenPort = %d", model.Str(w.PrivateKey), model.Int(w.ListenPort))
	if link, ok := overlayLink(c, i.Name); ok {
		p("FwMark = %#x", LineMark(c, link.Line))
	}
	for _, peer := range model.Peers(i) {
		if !model.MayConnect(c, peer.Disabled, peer.Expires, peer.User) {
			continue
		}
		// Every setting is written, so that removing one resets it.
		shared, keepalive := model.Str(peer.PresharedKey), "off"
		if shared == "" {
			shared = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		}
		if n := model.Int(peer.KeepaliveSeconds); n > 0 {
			keepalive = fmt.Sprint(n)
		}
		p("\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\nPersistentKeepalive = %s",
			peer.PublicKey, shared, strings.Join(model.List(peer.Networks), ", "), keepalive)
		// Names are looked up later, because that can take long and can fail.
		if host, _, err := model.Endpoint(model.Str(peer.Endpoint)); err == nil {
			if _, err := netip.ParseAddr(host); err == nil {
				p("Endpoint = %s", *peer.Endpoint)
			}
		}
	}
	return b.String()
}

// tailscale writes the configuration file of tailscaled. It must leave the
// rules, the DNS settings and the source addresses alone: those are ours.
func tailscale(c model.Config, i api.Interface) string {
	t := model.Tailscale(i)
	networks := append([]string{}, model.List(t.Networks)...)
	x := map[string]any{
		"Version": "alpha0", "Hostname": c.System.Hostname, "NetfilterMode": "off",
		"acceptDNS": false, "acceptRoutes": model.Bool(t.AcceptRoutes), "AdvertiseRoutes": networks,
		"AdvertiseExitNode": model.Bool(t.ExitNode), "DisableSNAT": true, "NoStatefulFiltering": true,
	}
	if k := model.Str(t.AuthKey); k != "" {
		x["AuthKey"] = k
	}
	if u := model.Str(t.ServerUrl); u != "" {
		x["ServerURL"] = u
	}
	b, _ := json.MarshalIndent(x, "", "  ")
	return string(b) + "\n"
}

func overlayLink(c model.Config, name string) (model.OverlayLink, bool) {
	for _, l := range model.Overlay(c) {
		if l.Name == name {
			return l, true
		}
	}
	return model.OverlayLink{}, false
}

func confQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// proposals gives the algorithms for the key exchange and for the traffic.
func proposals(s api.IpsecSettings, users bool) (ike, esp string) {
	ike = "aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-x25519,aes256gcm16-prfsha256-ecp256,aes128gcm16-prfsha256-x25519,aes128gcm16-prfsha256-ecp256"
	esp = "aes256gcm16-ecp384,aes256gcm16-x25519,aes256gcm16-ecp256,aes128gcm16-x25519,aes128gcm16-ecp256,aes256gcm16,aes128gcm16"
	pq := "aes256gcm16-prfsha384-prfsha256-ecp384-x25519-ecp256-ke1_mlkem768-ke1_mlkem1024"
	pqESP := "aes256gcm16-ecp384-x25519-ecp256-ke1_mlkem768-ke1_mlkem1024"
	if e := s.Encryption; (e == nil && users) || (e != nil && *e == api.IpsecSettingsEncryptionCompatible) {
		pq += ",aes256gcm16-prfsha384-prfsha256-modp2048-ke1_mlkem768,aes256-sha256-sha384-ecp256-ecp384-modp2048-ke1_mlkem768"
		pqESP += ",aes256gcm16-modp2048-ke1_mlkem768,aes256-sha256-ecp256-modp2048-ke1_mlkem768"
		ike += ",aes256gcm16-prfsha384-modp2048,aes256-sha256-ecp256,aes256-sha384-ecp384,aes256-sha256-modp2048,aes128-sha256-modp2048"
		esp += ",aes256gcm16-modp2048,aes256-sha256-ecp256,aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha256,aes128-sha256"
	}
	switch model.PostQuantum(s) {
	case api.IpsecSettingsPostQuantumOff:
		return ike, esp
	case api.IpsecSettingsPostQuantumRequired:
		ike = pq
	default:
		ike = pq + "," + ike
	}
	// The keys for the traffic also depend on those of the first exchange, so they
	// are safe without a second ML-KEM. Refusing others here would only break a
	// tunnel when its keys are renewed, long after it came up.
	return ike, pqESP + "," + esp
}

// selectors lists networks for a connection. None means all.
func selectors(networks []string) string {
	if len(networks) == 0 {
		return "0.0.0.0/0,::/0"
	}
	return strings.Join(networks, ",")
}

func ipsecSite(i api.Interface) string {
	s := model.Ipsec(i)
	ike, esp := proposals(s, false)
	remote, id := model.Str(s.RemoteAddress), model.Str(s.RemoteId)
	// The side that knows the address of the other keeps the tunnel up.
	start, onClose, onLoss := "start", "start", "restart"
	if remote == "" {
		remote, start, onClose, onLoss = "%any", "none", "none", "clear"
	}
	if id == "" {
		id = remote
	}
	local := ""
	if l := model.Str(s.LocalId); l != "" {
		local = "\n      id = " + confQuote(l)
	}
	return header + fmt.Sprintf(`connections {
  %[1]s {
    version = 2
    remote_addrs = %[2]s
    proposals = %[3]s
    dpd_delay = 15s
    keyingtries = 0
    unique = replace
    local {
      auth = psk%[4]s
    }
    remote {
      auth = psk
      id = %[5]s
    }
    children {
      %[1]s {
        local_ts = %[6]s
        remote_ts = %[7]s
        esp_proposals = %[8]s
        if_id_in = %[9]d
        if_id_out = %[9]d
        start_action = %[10]s
        close_action = %[11]s
        dpd_action = %[12]s
      }
    }
  }
}
secrets {
  ike-%[1]s {
    id = %[5]s
    secret = %[13]s
  }
}
`, i.Name, remote, ike, local, confQuote(id), selectors(model.List(s.LocalNetworks)), selectors(model.List(s.RemoteNetworks)), esp,
		model.TunnelID(i.Name), start, onClose, onLoss, confQuote(model.Str(s.PresharedKey)))
}

// poolRange leaves the address of the firewall itself out of the pool.
func poolRange(i api.Interface) string {
	pool, err := netip.ParsePrefix(model.Str(model.Ipsec(i).AddressPool))
	if err != nil {
		return ""
	}
	all := ipset.FromPrefix(pool)
	from, to := all.From.Next(), all.To.Prev()
	for _, a := range model.List(i.Addresses) {
		p, err := netip.ParsePrefix(a)
		if err != nil || p.Addr().Less(from) || to.Less(p.Addr()) {
			continue
		}
		// Keep the larger side.
		if below, above := distance(from, p.Addr()), distance(p.Addr(), to); above >= below {
			from = p.Addr().Next()
		} else {
			to = p.Addr().Prev()
		}
	}
	return from.String() + "-" + to.String()
}

func distance(a, b netip.Addr) uint32 {
	n := func(a netip.Addr) uint32 {
		x := a.As4()
		return uint32(x[0])<<24 | uint32(x[1])<<16 | uint32(x[2])<<8 | uint32(x[3])
	}
	return n(b) - n(a)
}

func ipsecUsers(i api.Interface) string {
	s := model.Ipsec(i)
	ike, esp := proposals(s, true)
	local := model.List(s.LocalNetworks)
	dns := model.List(s.ClientDns)
	if len(local) > 0 {
		// The DNS servers must be reachable through the tunnel too.
		for _, d := range dns {
			if a, err := netip.ParseAddr(d); err == nil {
				local = append(slices.Clone(local), netip.PrefixFrom(a, a.BitLen()).String())
			}
		}
	}
	pool := "\n    addrs = " + poolRange(i)
	if len(dns) > 0 {
		pool += "\n    dns = " + strings.Join(dns, ",")
	}
	pools := i.Name
	if p, err := netip.ParsePrefix(model.Str(s.AddressPoolIpv6)); err == nil {
		from, to := model.PoolRange6(p)
		pools += "," + i.Name + "-six"
		pool += fmt.Sprintf("\n  }\n  %s-six {\n    addrs = %s-%s", i.Name, from, to)
	}
	return header + fmt.Sprintf(`connections {
  %[1]s {
    version = 2
    proposals = %[2]s
    dpd_delay = 30s
    unique = never
    send_cert = always
    pools = %[9]s
    local {
      auth = pubkey
      certs = %[3]s
      id = %[4]s
    }
    remote {
      auth = eap-mschapv2
      eap_id = %%any
    }
    children {
      %[1]s {
        local_ts = %[5]s
        esp_proposals = %[6]s
        if_id_in = %[7]d
        if_id_out = %[7]d
        dpd_action = clear
      }
    }
  }
}
pools {
  %[1]s {%[8]s
  }
}
`, i.Name, ike, strings.TrimPrefix(IPsecCert, SwanctlDir+"/x509/"), confQuote(model.Str(s.ServerName)), selectors(local), esp, model.TunnelID(i.Name), pool, pools)
}

// tunnelRoutes lists the networks that i leads to by its own settings.
func tunnelRoutes(c model.Config, i api.Interface) []netip.Prefix {
	var words []string
	switch {
	case i.Type == api.InterfaceTypeWireguard:
		for _, p := range model.Peers(i) {
			if link, ok := overlayLink(c, i.Name); ok {
				// The rest follows the measurements.
				for _, x := range link.Peers {
					if x.Site.Name == p.Name {
						words = append(words, x.Address.String()+"/128")
					}
				}
			} else if model.MayConnect(c, p.Disabled, p.Expires, p.User) {
				words = append(words, model.List(p.Networks)...)
			}
		}
	case i.Type == api.InterfaceTypeOpenvpn:
		words = slices.Clone(model.List(model.Openvpn(i).RemoteNetworks))
		for _, cl := range model.OpenvpnClients(i) {
			if model.MayConnect(c, cl.Disabled, cl.Expires, cl.User) {
				words = append(words, model.List(cl.Networks)...)
			}
		}
	case model.ForUsers(i):
		words = []string{model.Str(model.Ipsec(i).AddressPool), model.Str(model.Ipsec(i).AddressPoolIpv6)}
	default:
		words = model.List(model.Ipsec(i).RemoteNetworks)
	}
	var out []netip.Prefix
	for _, w := range words {
		p, err := netip.ParsePrefix(w)
		if err != nil || p.Bits() == 0 {
			continue
		}
		// The address of the interface already brings a route to its network.
		covered := slices.ContainsFunc(model.List(i.Addresses), func(a string) bool {
			n, err := netip.ParsePrefix(a)
			return err == nil && n.Bits() <= p.Bits() && n.Contains(p.Addr())
		})
		if !covered {
			out = append(out, p)
		}
	}
	return out
}

// tunnelSource picks the address the firewall itself uses towards a site, as
// the other side only accepts the agreed networks.
func tunnelSource(c model.Config, i api.Interface, dst netip.Prefix) string {
	if i.Type != api.InterfaceTypeIpsec || len(model.List(i.Addresses)) > 0 {
		return ""
	}
	for _, l := range model.List(model.Ipsec(i).LocalNetworks) {
		n, err := netip.ParsePrefix(l)
		if err != nil || n.Addr().Is4() != dst.Addr().Is4() {
			continue
		}
		for _, o := range c.Interfaces {
			for _, a := range model.List(o.Addresses) {
				if p, err := netip.ParsePrefix(a); err == nil && n.Contains(p.Addr()) {
					return p.Addr().String()
				}
			}
		}
	}
	return ""
}

// OffloadIPsec lets the network card encrypt the tunnels in files. What a card cannot
// do, the processor does. Only for machines with such a card, because tunnels connect
// again when their file changes.
func OffloadIPsec(files map[string]File) {
	for name, f := range files {
		if !strings.HasPrefix(name, IPsecDir+"/"+IPsecPrefix) {
			continue
		}
		var b strings.Builder
		for l := range strings.Lines(f.Content) {
			b.WriteString(l)
			if before, _, ok := strings.Cut(l, "esp_proposals = "); ok && strings.TrimSpace(before) == "" {
				b.WriteString(before + "hw_offload = auto\n")
			}
		}
		f.Content = b.String()
		files[name] = f
	}
}
