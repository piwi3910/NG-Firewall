// Package peer lets two firewalls recognise each other by key.
package peer

import (
	"context"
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
	"net"
	"os"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// HandshakeTime is the longest that connecting may take.
const HandshakeTime = 10 * time.Second

// Identity is the key with which a firewall proves who it is. Both sides of a
// connection remember the fingerprint of the other, so no certificate
// authority is involved and nothing expires.
type Identity struct {
	Fingerprint string
	Key         ed25519.PrivateKey
	Certificate tls.Certificate
}

// Fingerprint names a public key.
func Fingerprint(key any) string {
	b, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Load reads the key at path, or makes it.
func Load(path string) (*Identity, error) {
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
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Kuvryn Guard"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &Identity{Fingerprint(key.Public()), key, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}, nil
}

// Of is the fingerprint of the other side of a connection.
func Of(s tls.ConnectionState) string {
	if len(s.PeerCertificates) == 0 {
		return ""
	}
	return Fingerprint(s.PeerCertificates[0].PublicKey)
}

// Dial connects to address and checks that the other side has the key we expect.
func Dial(ctx context.Context, id *Identity, address, key, proto string) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, HandshakeTime)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{KeepAlive: 30 * time.Second},
		Config: &tls.Config{
			Certificates: []tls.Certificate{id.Certificate}, MinVersion: tls.VersionTLS13,
			ServerName: "central.ngfw.internal", NextProtos: []string{proto},
			// The key is checked instead of a certificate chain.
			InsecureSkipVerify: true,
			VerifyConnection: func(s tls.ConnectionState) error {
				if Of(s) != key {
					return errors.New("another machine answered: its key is not the expected one")
				}
				if s.NegotiatedProtocol != proto {
					return errors.New("the other side has other software")
				}
				return nil
			},
		},
	}
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}
