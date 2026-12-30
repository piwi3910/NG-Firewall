package central

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/store"
)

// identity is the key with which a firewall proves who it is to a server, and
// a server to its firewalls. Both sides remember the fingerprint of the other,
// so no certificate authority is involved and nothing expires.
type identity struct {
	Fingerprint string
	key         ed25519.PrivateKey
	cert        tls.Certificate
}

func fingerprint(key any) string {
	b, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// loadIdentity reads the key in dir, or makes it.
func loadIdentity(dir string) (*identity, error) {
	path := filepath.Join(dir, "central.key")
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		var der []byte
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if der, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
			return nil, err
		}
		b = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := store.Write(path, b, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, fmt.Errorf("%s is damaged", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s has another kind of key", path)
	}
	// The certificate only carries the key. Nobody looks at its dates.
	t := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "NG Firewall central management"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &identity{fingerprint(key.Public()), key, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}, nil
}

// peer is the fingerprint of the other side of a connection.
func peer(s tls.ConnectionState) string {
	if len(s.PeerCertificates) == 0 {
		return ""
	}
	return fingerprint(s.PeerCertificates[0].PublicKey)
}
