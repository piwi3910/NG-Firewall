package strong

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestServer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	conf := Server(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	for name, x := range map[string]struct {
		client *tls.Config
		ok     bool
	}{
		"TLS 1.3":         {&tls.Config{MinVersion: tls.VersionTLS13}, true},
		"TLS 1.2 AES-GCM": {&tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}, true},
		"TLS 1.2 AES-CBC": {&tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}}, false},
		"TLS 1.1":         {&tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}, false},
	} {
		a, b := net.Pipe()
		go func() {
			_ = tls.Server(a, conf).Handshake()
			_ = a.Close()
		}()
		x.client.InsecureSkipVerify = true
		if err := tls.Client(b, x.client).Handshake(); (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
		_ = b.Close()
	}
}

// Nothing else in our code may choose old versions of TLS or broken ciphers. Settings that do
// belong in internal/model/weak.json, which warns about them.
func TestNothingWeakInOurCode(t *testing.T) {
	old := regexp.MustCompile(`VersionSSL30|VersionTLS1[01]\b|InsecureCipherSuites|_RC4_|_3DES_|_CBC_SHA|"crypto/(rc4|des)"`)
	allowed := map[string]bool{
		"internal/decrypt/own.go": true, // only looks at the certificate of an old server
	}
	root := "../.."
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, _ os.DirEntry, err error) error {
			if err != nil || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			name, _ := filepath.Rel(root, p)
			if m := old.Find(b); m != nil && !allowed[filepath.ToSlash(name)] {
				t.Errorf("%s has %s", name, m)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
