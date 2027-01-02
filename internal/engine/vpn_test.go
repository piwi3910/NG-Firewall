package engine

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func withVPN(t *testing.T) (*Engine, string) {
	t.Helper()
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	d := e.Draft()
	d.Config.Interfaces = append(d.Config.Interfaces,
		api.Interface{Name: "wg0", Type: api.InterfaceTypeWireguard, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.8.0.1/30"},
			Wireguard: &api.WireguardSettings{ListenPort: model.Ptr(51820), PublicAddress: model.Ptr("vpn.example.com"), ClientNetworks: &[]string{"192.168.1.0/24"}, ClientDns: &[]string{"9.9.9.9"}}},
		api.Interface{Name: "ike0", Type: api.InterfaceTypeIpsec, Mode: api.InterfaceModeNone,
			Ipsec: &api.IpsecSettings{Role: model.Ptr(api.IpsecSettingsRoleUsers), ServerName: model.Ptr("vpn.example.com"), AddressPool: model.Ptr("10.9.0.0/24")}})
	d.Config.Zones = append(d.Config.Zones, api.Zone{Name: "vpn", Interfaces: []string{"wg0", "ike0"}})
	if _, err := e.SetDraft(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	return e, dir
}

func TestAddWireguardClient(t *testing.T) {
	e, _ := withVPN(t)
	out, err := e.AddVPNClient("wg0", api.VpnClientRequest{Name: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.8.0.2/32", "DNS = 9.9.9.9", "AllowedIPs = 192.168.1.0/24, 9.9.9.9/32", "Endpoint = vpn.example.com:51820"} {
		if !strings.Contains(*out.Config, want) {
			t.Errorf("%q is not in\n%s", want, *out.Config)
		}
	}
	i := e.draft.Config.Interfaces[2]
	private := strings.Fields(strings.SplitAfter(*out.Config, "PrivateKey = ")[1])[0]
	if p := model.Peers(i)[0]; p.PublicKey != model.WireguardPublic(private) || !strings.Contains(*out.Config, "PresharedKey = "+*p.PresharedKey) {
		t.Error("the keys of the client and the firewall do not match")
	}
	d := e.Draft()
	if len(d.Problems) > 0 {
		t.Errorf("problems: %+v", d.Problems)
	}
	shown := d.Config.Interfaces[2]
	if *shown.Wireguard.PrivateKey != model.SecretMask || *model.Peers(shown)[0].PresharedKey != model.SecretMask {
		t.Error("keys are shown")
	}
	var refused *VPNError
	if _, err := e.AddVPNClient("wg0", api.VpnClientRequest{Name: "phone"}); !errors.As(err, &refused) {
		t.Errorf("same name twice: %v", err)
	}
	if _, err := e.AddVPNClient("wg0", api.VpnClientRequest{Name: "tablet"}); !errors.As(err, &refused) || !strings.Contains(err.Error(), "no free address") {
		t.Errorf("full network: %v", err)
	}
	if _, err := e.AddVPNClient("eth0", api.VpnClientRequest{Name: "x"}); !errors.Is(err, ErrNoVPN) {
		t.Errorf("not a tunnel: %v", err)
	}
	if _, err := e.AddVPNClient("ike0", api.VpnClientRequest{Name: "mac", User: model.Ptr("nobody")}); err == nil {
		t.Error("a client got a user that does not exist")
	}
}

func TestIPsecClientAndCertificate(t *testing.T) {
	e, dir := withVPN(t)
	out, err := e.AddVPNClient("ike0", api.VpnClientRequest{Name: "mac"})
	if err != nil || len(*out.Password) < 20 {
		t.Fatal(out, err)
	}
	r := render.Rendered{Files: map[string]render.File{}}
	e.addVPNCertificate(e.draft.Config, &r)
	ca, err := e.VPNCertificate()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	b, _ := pem.Decode([]byte(r.Files[render.IPsecCert].Content))
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "vpn.example.com"}); err != nil {
		t.Error(err)
	}
	if r.Files[render.IPsecKey].Mode != 0o600 {
		t.Error("others can read the key")
	}
	// Asking again must not make new certificates: clients trust the first.
	if again, _ := e.VPNCertificate(); string(again) != string(ca) {
		t.Error("the authority changed")
	}
	// The readable file must not show secrets. The state next to it does, for
	// the firewall alone.
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), *out.Password) {
			return err
		}
		if f, err := d.Info(); err != nil || f.Mode().Perm() != 0o600 || filepath.Ext(p) != ".json" {
			t.Errorf("%s shows a password", p)
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
}

func TestChosenCertificates(t *testing.T) {
	e, dir := withVPN(t)
	c := model.Clone(e.draft.Config)
	c.Authorities = &[]api.CertificateAuthority{{Name: "home", Type: "own"}}
	c.Certificates = &[]api.Certificate{
		{Name: "vpn", Domains: []string{"vpn.example.com"}, Challenge: model.FromOwn, Authority: model.Ptr("home")},
		{Name: "wifi", Domains: []string{"wifi.example.com"}, Challenge: model.FromRequest},
	}
	model.MakeSecrets(&c)
	c.Interfaces[3].Ipsec.Certificate = model.Ptr("vpn")
	c.Radius = &api.Radius{Enabled: model.Ptr(true), Certificate: model.Ptr("wifi")}
	if err := certs.New(filepath.Join(dir, "certificates"), nil, nil).Prepare(c); err != nil {
		t.Fatal(err)
	}
	r := render.Rendered{Files: map[string]render.File{}}
	e.addVPNCertificate(c, &r)
	e.addRadiusCertificate(c, &r)
	read := func(name string) *x509.Certificate {
		p, _ := pem.Decode([]byte(r.Files[name].Content))
		if p == nil {
			t.Fatal("no file ", name)
		}
		x, err := x509.ParseCertificate(p.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	leaf, issuer := read(render.IPsecCert), read(render.IPsecIssuers+"/kvguard-1.pem")
	if leaf.VerifyHostname("vpn.example.com") != nil || leaf.CheckSignatureFrom(issuer) != nil || !strings.Contains(r.Files[render.IPsecKey].Content, "PRIVATE KEY") {
		t.Error("the VPN does not show the chosen certificate")
	}
	// Until the company answers, the one that the firewall made stays.
	if read(render.RadiusCert).VerifyHostname(model.RadiusServer) != nil {
		t.Error("RADIUS has no certificate meanwhile")
	}
}
