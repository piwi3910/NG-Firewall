package model

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func withAuthorities() Config {
	c := Config{
		System:       api.System{Hostname: "fw"},
		Interfaces:   []api.Interface{{Name: "wan0", Type: "ethernet", Mode: "dhcp"}},
		Zones:        []api.Zone{{Name: "outside", Interfaces: []string{"wan0"}, Access: &[]api.ZoneAccess{"https"}}},
		Certificates: &[]api.Certificate{},
	}
	c.Authorities = &[]api.CertificateAuthority{
		{Name: "home", Type: "own"},
		{Name: "lab", Type: "acme", Directory: Ptr("https://ca.example.com/acme"), AcceptTerms: Ptr(true)},
	}
	*c.Certificates = append(*c.Certificates,
		api.Certificate{Name: "nas", Domains: []string{"nas.home.arpa", "192.168.1.5"}, Challenge: FromOwn, Authority: Ptr("home")},
		api.Certificate{Name: "office", Domains: []string{"vpn.example.com"}, Challenge: FromRequest, KeyType: Ptr(api.KeyType("rsa2048"))},
		api.Certificate{Name: "test", Domains: []string{"test"}, Challenge: FromSelf},
		api.Certificate{Name: "inside", Domains: []string{"wiki"}, Challenge: "http", Zone: Ptr("outside"), Authority: Ptr("lab")})
	MakeSecrets(&c)
	return c
}

func at2(c Config, name string) *api.Certificate {
	for i := range *c.Certificates {
		if (*c.Certificates)[i].Name == name {
			return &(*c.Certificates)[i]
		}
	}
	return nil
}

func TestAuthorities(t *testing.T) {
	c := withAuthorities()
	if p := Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	before := Str((*c.Authorities)[0].Key)
	if MakeSecrets(&c) || Str((*c.Authorities)[0].Key) != before {
		t.Error("the keys were made again")
	}
	by, err := Authority((*c.Authorities)[0])
	if err != nil {
		t.Fatal(err)
	}
	b, err := SignCertificate(*at2(c, "nas"), by)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Pair(string(b), string(b))
	if err != nil || len(p.Certificate) != 2 {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(by.Leaf)
	for _, name := range []string{"nas.home.arpa", "192.168.1.5"} {
		if _, err := p.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Error(name, err)
		}
	}
	// The identity follows from what is signed, and that of earlier ones stays.
	id := CertificateID(c, *at2(c, "nas"))
	at2(c, "nas").KeyType = Ptr(api.KeyType("rsa2048"))
	if CertificateID(c, *at2(c, "nas")) == id {
		t.Error("another kind of key needs another certificate")
	}
	x := api.Certificate{Domains: []string{"b.example.com", "A.example.com"}, Challenge: "dns"}
	if got := CertificateID(Config{}, x); got != "1da6138dc461238b3c7c35fc" {
		t.Errorf("certificates from before would be requested again: %s", got)
	}
}

func TestSigningRequest(t *testing.T) {
	c := withAuthorities()
	x := at2(c, "office")
	b, err := SigningRequest(*x)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(b)
	r, err := x509.ParseCertificateRequest(p.Bytes)
	if err != nil || r.CheckSignature() != nil || r.DNSNames[0] != "vpn.example.com" {
		t.Fatal(err, r)
	}
	if k, ok := r.PublicKey.(*rsa.PublicKey); !ok || k.N.BitLen() != 2048 {
		t.Error("the kind of key was not followed")
	}
	// A certificate for another key.
	b, err = SignCertificate(api.Certificate{Domains: x.Domains}, nil)
	if err != nil {
		t.Fatal(err)
	}
	x.Chain = Ptr(string(b))
	if got := said(Validate(c)); !strings.Contains(got, "another signing request") {
		t.Error(got)
	}
}

func said(l []api.Problem) string {
	var s []string
	for _, p := range l {
		s = append(s, strings.Join(p.Path, " ")+": "+p.Message)
	}
	return strings.Join(s, "\n")
}

func TestAuthorityProblems(t *testing.T) {
	leaf, _ := SignCertificate(api.Certificate{Domains: []string{"x.example.com"}}, nil)
	for want, change := range map[string]func(c *Config){
		"certificates nas authority: Choose":             func(c *Config) { at2(*c, "nas").Authority = nil },
		"certificates nas authority: lab is an ACME":     func(c *Config) { at2(*c, "nas").Authority = Ptr("lab") },
		"certificates inside authority: home signs":      func(c *Config) { at2(*c, "inside").Authority = Ptr("home") },
		"certificates test authority: The authority has": func(c *Config) { at2(*c, "test").Authority = Ptr("home") },
		"authorities lab acceptTerms":                    func(c *Config) { (*c.Authorities)[1].AcceptTerms = nil },
		"authorities home chain: this certificate may not": func(c *Config) {
			(*c.Authorities)[0].Chain, (*c.Authorities)[0].Key = Ptr(string(leaf)), Ptr(string(leaf))
		},
		"certificates inside domains: An address needs": func(c *Config) {
			x := at2(*c, "inside")
			x.Domains, x.Challenge = []string{"192.0.2.1"}, "dns"
		},
		"certificates inside keyType":         func(c *Config) { at2(*c, "inside").KeyType = Ptr(api.KeyType("dsa")) },
		"certificates nas profile":            func(c *Config) { at2(*c, "nas").Profile = Ptr("shortlived") },
		"decryption authority: lab issues":    func(c *Config) { c.Decryption = &api.Decryption{Authority: Ptr("lab")} },
		"radius certificate: There is no":     func(c *Config) { c.Radius = &api.Radius{Certificate: Ptr("nope")} },
		"certificates nas domains: \"01.2.3.": func(c *Config) { at2(*c, "nas").Domains = []string{"01.2.3.4"} },
	} {
		c := withAuthorities()
		change(&c)
		if got := said(Validate(c)); !strings.Contains(got, want) {
			t.Errorf("%q is not in\n%s", want, got)
		}
	}
}

func TestReadPair(t *testing.T) {
	c := withAuthorities()
	by, _ := Authority((*c.Authorities)[0])
	b, _ := SignCertificate(*at2(c, "nas"), by)
	p, _ := Pair(string(b), string(b))
	file, err := pkcs12.Modern.Encode(p.PrivateKey, p.Leaf, []*x509.Certificate{by.Leaf}, "secret")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadPair(file, "secret")
	if err != nil || len(got.Certificate) != 2 || !got.Leaf.Equal(p.Leaf) {
		t.Fatal(err)
	}
	if _, err := ReadPair(file, "wrong"); err != ErrPassword {
		t.Error(err)
	}
	if _, err := ReadPair([]byte("nothing"), ""); err == nil {
		t.Error("nonsense was read")
	}
	if got, err := ReadPair(b, ""); err != nil || !got.Leaf.Equal(p.Leaf) {
		t.Error(err)
	}
}

// A new name of a certificate or an authority goes into every service that chose it,
// and the files and keys stay the same.
func TestRenamedCertificates(t *testing.T) {
	var c Config
	err := json.Unmarshal([]byte(`{"authorities":[{"name":"home","type":"own"}],
		"certificates":[{"name":"nas","domains":["nas.home.arpa"],"challenge":"own-authority","authority":"home"}],
		"system":{"certificate":"nas"},"radius":{"enabled":true,"certificate":"nas"},"decryption":{"authority":"home"},"ntp":{"certificate":"nas"},
		"interfaces":[{"name":"ike","type":"ipsec","ipsec":{"mode":"users","certificate":"nas"}}],
		"policies":[{"name":"web","from":"outside","action":"allow","sendTo":{"pool":"p","certificate":"nas"}}]}`), &c)
	if err != nil {
		t.Fatal(err)
	}
	MakeSecrets(&c)
	Identify(&c)
	id := CertificateID(c, (*c.Certificates)[0])
	got, ok := Rename(c, []Renamed{{Collection: "authorities", From: "home", To: "inside"}, {Collection: "certificates", From: "nas", To: "storage"}})
	if !ok {
		t.Fatal("not renamed")
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), `"nas"`) || strings.Contains(string(b), `"home"`) || strings.Count(string(b), `"storage"`) != 6 || strings.Count(string(b), `"inside"`) != 3 {
		t.Errorf("%s", b)
	}
	if CertificateID(got, (*got.Certificates)[0]) != id {
		t.Error("the certificate is made again")
	}
}
