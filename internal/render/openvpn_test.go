package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func openvpnFile(i api.Interface, access ...api.ZoneAccess) string {
	c := model.Config{Interfaces: []api.Interface{i}, Zones: []api.Zone{{Name: "vpn", Interfaces: []string{i.Name}, Access: &access}}}
	model.Normalize(&c)
	model.MakeSecrets(&c)
	r := Rendered{Files: map[string]File{}}
	openvpn(&r, c, objects.Contents{})
	return r.Files[OpenvpnFile(i.Name)].Content
}

func TestOpenvpnServerFile(t *testing.T) {
	i := api.Interface{Name: "ovpn", Type: api.InterfaceTypeOpenvpn, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.10.0.1/24"},
		Openvpn: &api.OpenvpnSettings{}}
	got := openvpnFile(i, api.ZoneAccessDns)
	for _, want := range []string{"\nport 1194\nproto udp6\n", "\nscript-security 0\n", "\nmanagement-client-auth\n", "\nverify-client-cert require\n", "\nifconfig 10.10.0.1 255.255.255.0\n",
		"\nauth-gen-token 0 external-auth\n", `push "dhcp-option DNS 10.10.0.1"`, `push "redirect-gateway def1"`, `push "block-ipv6"`, "<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in\n%s", want, got)
		}
	}
	i.Openvpn.ClientNetworks, i.Openvpn.ClientDns = &[]string{"192.168.1.0/24", "10.10.0.0/24", "fd00::/64"}, &[]string{"192.168.9.9"}
	i.Openvpn.SignIn, i.Openvpn.Protocol = model.Ptr(api.OpenvpnSettingsSignInCertificate), model.Ptr(api.OpenvpnSettingsProtocolTcp)
	got = openvpnFile(i)
	for _, want := range []string{"\nproto tcp6-server\n", `push "route 192.168.1.0 255.255.255.0"`, `push "route 192.168.9.9 255.255.255.255"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in\n%s", want, got)
		}
	}
	for _, bad := range []string{"auth-gen-token", "redirect-gateway", "route-ipv6", "route 10.10.0.0", "explicit-exit-notify"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q is in\n%s", bad, got)
		}
	}
}

// Everything that a file of a stranger can set must stay inside its own line.
func TestOpenvpnClientFileIsSafe(t *testing.T) {
	kind := api.OpenvpnSettingsKeyProtectionTlsAuth
	evil := "\nup /bin/evil\n"
	got := openvpnFile(api.Interface{Name: "prov", Type: api.InterfaceTypeOpenvpn, Mode: api.InterfaceModeNone, Openvpn: &api.OpenvpnSettings{
		Role: model.Ptr(api.OpenvpnSettingsRoleClient), Servers: &[]string{"vpn.example.com:1194", "a b" + evil + ":1"},
		Authority: model.Ptr(evil + "</ca>" + evil), Certificate: model.Ptr(evil), PrivateKey: model.Ptr(evil),
		SharedKey: model.Ptr(evil + model.NewOpenvpnKey() + evil), KeyProtection: &kind,
		Username: model.Ptr("me"), Password: model.Ptr("pass word"), Ciphers: &[]api.OpenvpnSettingsCiphers{"aes-256-gcm", "aes-128-cbc"}}})
	if strings.Contains(got, "evil") {
		t.Errorf("a line got through:\n%s", got)
	}
	for _, want := range []string{"\nremote vpn.example.com 1194\n", "\nroute-noexec\n", "\nscript-security 0\n", "\ndata-ciphers-fallback AES-128-CBC\n", "\nremote-cert-tls server\n", "<auth-user-pass>\nme\npass word\n</auth-user-pass>"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in\n%s", want, got)
		}
	}
}
