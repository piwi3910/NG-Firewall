package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func withTunnels() model.Config {
	c := model.Config{
		Users: []api.User{{Name: "anna"}, {Name: "bob", Disabled: model.Ptr(true)}},
		Interfaces: []api.Interface{
			{Name: "wg0", Type: api.InterfaceTypeWireguard, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.8.0.1/24"}, Wireguard: &api.WireguardSettings{
				ListenPort: model.Ptr(51820),
				Peers: &[]api.WireguardPeer{
					{Name: "anna", User: model.Ptr("anna"), PublicKey: "KEYANNA", Networks: &[]string{"10.8.0.2/32"}},
					{Name: "bob", User: model.Ptr("bob"), PublicKey: "KEYBOB", Networks: &[]string{"10.8.0.3/32", "10.50.0.0/16"}},
					{Name: "branch", PublicKey: "KEYBRANCH", Networks: &[]string{"10.20.0.0/16"}, Endpoint: model.Ptr("branch.example.com:51820")},
				}}},
			{Name: "site0", Type: api.InterfaceTypeIpsec, Mode: api.InterfaceModeNone, Ipsec: &api.IpsecSettings{
				RemoteAddress: model.Ptr("198.51.100.7"), PresharedKey: model.Ptr(`se"cret\ }`), RemoteNetworks: &[]string{"10.30.0.0/16"}}},
			{Name: "ike0", Type: api.InterfaceTypeIpsec, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.9.0.1/24"}, Ipsec: &api.IpsecSettings{
				Role: model.Ptr(api.IpsecSettingsRoleUsers), ServerName: model.Ptr("vpn.example.com"), AddressPool: model.Ptr("10.9.0.0/24"), AddressPoolIpv6: model.Ptr("fd00:9::/64"),
				LocalNetworks: &[]string{"192.168.1.0/24"}, ClientDns: &[]string{"10.9.0.1"},
				Clients: &[]api.IpsecClient{{Name: "a", User: model.Ptr("anna"), Password: model.Ptr("one")}, {Name: "b", User: model.Ptr("bob"), Password: model.Ptr("two")}}}},
		},
	}
	model.Normalize(&c)
	return c
}

func files(c model.Config) Rendered {
	r := Rendered{Files: map[string]File{}}
	vpn(&r, c, objects.Contents{})
	tunnels(&r, c, objects.Contents{})
	return r
}

func has(t *testing.T, what, text string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(text, w) {
			t.Errorf("%s lacks %q:\n%s", what, w, text)
		}
	}
}

func TestPostQuantum(t *testing.T) {
	for _, users := range []bool{false, true} {
		ike, esp := proposals(api.IpsecSettings{}, users)
		first, rest, _ := strings.Cut(ike, ",")
		if !strings.Contains(first, "ke1_mlkem768") || !strings.Contains(rest, "aes256gcm16-prfsha384-ecp384,") || !strings.HasSuffix(esp, "aes128gcm16") && !users {
			t.Errorf("by default it is offered first, and others are still accepted: %s / %s", ike, esp)
		}
		for _, e := range []api.IpsecSettingsEncryption{api.IpsecSettingsEncryptionModern, api.IpsecSettingsEncryptionCompatible} {
			ike, _ = proposals(api.IpsecSettings{PostQuantum: model.Ptr(api.IpsecSettingsPostQuantumRequired), Encryption: &e}, users)
			for _, p := range strings.Split(ike, ",") {
				if !strings.Contains(p, "ke1_mlkem") {
					t.Errorf("required accepts %s", p)
				}
			}
			ike, esp = proposals(api.IpsecSettings{PostQuantum: model.Ptr(api.IpsecSettingsPostQuantumOff), Encryption: &e}, users)
			if strings.Contains(ike+esp, "mlkem") {
				t.Errorf("off still offers it: %s / %s", ike, esp)
			}
		}
	}
}

func TestTunnelFiles(t *testing.T) {
	c := withTunnels()
	r := files(c)
	wg := r.Files[WireguardFile("wg0")]
	has(t, "wg0", wg.Content, "ListenPort = 51820", "PublicKey = KEYANNA", "AllowedIPs = 10.20.0.0/16")
	if strings.Contains(wg.Content, "KEYBOB") {
		t.Error("a disabled user can still connect with WireGuard")
	}
	if strings.Contains(wg.Content, "Endpoint") {
		t.Error("a name in the file makes applying wait for DNS")
	}
	site := r.Files[IPsecFile("site0")]
	has(t, "site0", site.Content, `secret = "se\"cret\\ }"`, `id = "198.51.100.7"`, "remote_ts = 10.30.0.0/16", "start_action = start")
	if strings.Contains(site.Content, "modp2048") {
		t.Error("site to site uses older methods without being asked")
	}
	users := r.Files[IPsecFile("ike0")]
	has(t, "ike0", users.Content, "addrs = 10.9.0.2-10.9.0.254", "pools = ike0,ike0-six", "addrs = fd00:9::1:0-fd00:9::1:ffff", "local_ts = 192.168.1.0/24,10.9.0.1/32")
	clients := r.Files[IPsecClients]
	has(t, "clients", clients.Content, `secret = "one"`)
	if strings.Contains(clients.Content, "two") {
		t.Error("a disabled user can still connect with IPsec")
	}
	for _, f := range []File{wg, site, clients} {
		if f.Mode != 0o600 {
			t.Errorf("a file with secrets has mode %o", f.Mode)
		}
	}
	if len(r.Units) != 1 || r.Units[0].Name != IPsecUnit {
		t.Errorf("units: %+v", r.Units)
	}
}

func TestNoTunnelsNeedNothing(t *testing.T) {
	r := files(model.Config{})
	if len(r.Files)+len(r.Units) > 0 {
		t.Errorf("%+v", r)
	}
}

func TestTunnelPortsAndRoutes(t *testing.T) {
	c := withTunnels()
	in := strings.Join(vpnInput(c), "\n")
	has(t, "input", in, "udp dport 51820 accept", "udp dport { 500, 4500 } accept")
	c.Interfaces = c.Interfaces[:2] // now only one known address uses IPsec
	in = strings.Join(vpnInput(c), "\n")
	has(t, "input", in, "ip saddr { 198.51.100.7 } udp dport { 500, 4500 } accept")
	if strings.Contains(in, "\nudp dport { 500") {
		t.Errorf("IPsec is open to everybody:\n%s", in)
	}
	var got []string
	for _, i := range withTunnels().Interfaces {
		for _, p := range tunnelRoutes(c, i) {
			got = append(got, i.Name+" "+p.String())
		}
	}
	if s := strings.Join(got, ", "); s != "wg0 10.20.0.0/16, site0 10.30.0.0/16, ike0 fd00:9::/64" {
		t.Errorf("routes: %s", s)
	}
}

func TestTailscaleLeavesOurSettingsAlone(t *testing.T) {
	c := model.Config{System: api.System{Hostname: "fw"}, Interfaces: []api.Interface{{Name: "ts0", Type: api.InterfaceTypeTailscale, Mode: api.InterfaceModeNone,
		Tailscale: &api.TailscaleSettings{AuthKey: model.Ptr("tskey-1"), Networks: &[]string{"192.168.1.0/24"}}}}}
	r := files(c)
	f := r.Files[TailscaleFile]
	has(t, "tailscale", f.Content, `"NetfilterMode": "off"`, `"acceptDNS": false`, `"DisableSNAT": true`, `"AuthKey": "tskey-1"`, `"192.168.1.0/24"`, `"acceptRoutes": false`)
	if f.Mode != 0o600 {
		t.Errorf("the key can be read by others: %o", f.Mode)
	}
	if len(r.Units) != 1 || r.Units[0].Name != TailscaleUnit {
		t.Errorf("units: %+v", r.Units)
	}
}
