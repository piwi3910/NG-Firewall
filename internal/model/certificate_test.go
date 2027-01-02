package model

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestPairAcceptsWhatAuthoritiesSend(t *testing.T) {
	text := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	issue := func(name string, key crypto.Signer, parent *x509.Certificate, by crypto.Signer) *x509.Certificate {
		x := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
		if parent == nil {
			parent, by = x, key
		}
		der, err := x509.CreateCertificate(rand.Reader, x, parent, key.Public(), by)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ec := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	k1, k2 := ec(), ec()
	k3, _ := rsa.GenerateKey(rand.Reader, 2048)
	root := issue("root.example.com", k1, nil, nil)
	middle := issue("middle.example.com", k2, root, k1)
	leaf := issue("www.example.com", k3, middle, k2)
	chain := text("CERTIFICATE", root.Raw) + "Bag Attributes: none\n" + text("CERTIFICATE", leaf.Raw) + text("CERTIFICATE", middle.Raw)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(k3)
	for name, key := range map[string]string{
		"PKCS 1": text("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k3)),
		"PKCS 8": text("PRIVATE KEY", pkcs8),
	} {
		for way, change := range map[string]func(string) string{
			"as it is": func(s string) string { return s },
			"one line": func(s string) string { return strings.ReplaceAll(s, "\n", " ") },
			"Windows":  func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") },
		} {
			c, err := Pair(change(chain), change(key))
			if err != nil {
				t.Errorf("%s, %s: %v", name, way, err)
				continue
			}
			if len(c.Certificate) != 3 || !c.Leaf.Equal(leaf) || string(c.Certificate[1]) != string(middle.Raw) {
				t.Errorf("%s, %s: the order is wrong", name, way)
			}
			b, err := PairPEM(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tls.X509KeyPair(b, b); err != nil {
				t.Errorf("%s, %s: %v", name, way, err)
			}
		}
	}
	c := Config{
		System:     api.System{Hostname: "fw"},
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.168.1.1/24"}}},
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}}},
	}
	c.Certificates = &[]api.Certificate{{Name: "own", Domains: []string{}, Challenge: "upload", Chain: &chain, Key: Ptr(text("PRIVATE KEY", pkcs8))}}
	if p := Validate(c); len(p) != 0 {
		t.Errorf("a whole file is not accepted: %v", p)
	}
	other, _ := x509.MarshalPKCS8PrivateKey(ec())
	for want, x := range map[string][2]string{
		"does not belong":         {chain, text("PRIVATE KEY", other)},
		"protected":               {chain, text("ENCRYPTED PRIVATE KEY", pkcs8)},
		"with a password":         {chain, "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----"},
		"enter the certificate":   {"hello", text("PRIVATE KEY", pkcs8)},
		"enter the private key":   {chain, chain},
		"certificates is damaged": {strings.Replace(chain, "MII", "MIX", 1), text("PRIVATE KEY", pkcs8)},
	} {
		if _, err := Pair(x[0], x[1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}
