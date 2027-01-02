// Package vpn runs the tunnels next to the configuration: certificates, state
// and names of peers whose address changes.
package vpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	serverLife  = 398 * 24 * time.Hour // some systems refuse longer ones
	renewBefore = 60 * 24 * time.Hour
)

type pair struct {
	cert     *x509.Certificate
	key      *rsa.PrivateKey
	cPEM     []byte
	keyBytes []byte
}

func load(path string) (*pair, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, rest := pem.Decode(b)
	k, _ := pem.Decode(rest)
	if c == nil || k == nil {
		return nil, fmt.Errorf("%s is damaged", path)
	}
	p := &pair{cPEM: pem.EncodeToMemory(c), keyBytes: pem.EncodeToMemory(k)}
	if p.cert, err = x509.ParseCertificate(c.Bytes); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if p.key, err = x509.ParsePKCS1PrivateKey(k.Bytes); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// issue makes a key and a certificate for t, signed by ca or by itself. RSA is
// what the VPN clients of all systems accept.
func issue(path string, t *x509.Certificate, ca *pair) (*pair, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	if t.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)); err != nil {
		return nil, err
	}
	t.NotBefore = time.Now().Add(-time.Hour)
	parent, signer := t, key
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	b := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})...)
	if err := store.Write(path, b, 0o600); err != nil {
		return nil, err
	}
	return load(path)
}

func authority(dir string) (*pair, error) {
	path := filepath.Join(dir, "vpn-ca.pem")
	p, err := load(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return p, err
	}
	return issue(path, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Kuvryn Guard VPN"},
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
	}, nil)
}

// CA returns the certificate that IPsec clients must trust, in PEM format. It
// is made on first use and stays in dir.
func CA(dir string) ([]byte, error) {
	p, err := authority(dir)
	if err != nil {
		return nil, err
	}
	return p.cPEM, nil
}

// ServerCertificate returns the certificate and key for a server that clients
// reach under name, kept in file. It is replaced when the name changes or the
// end is near.
func ServerCertificate(dir, file, name string) (cert, key []byte, err error) {
	ca, err := authority(dir)
	if err != nil {
		return nil, nil, err
	}
	path := filepath.Join(dir, file)
	p, err := load(path)
	if err != nil || p.cert.VerifyHostname(name) != nil || time.Until(p.cert.NotAfter) < renewBefore || p.cert.CheckSignatureFrom(ca.cert) != nil {
		t := &x509.Certificate{
			Subject:            pkix.Name{CommonName: name},
			NotAfter:           time.Now().Add(serverLife),
			KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 8, 2, 2}}, // IKE intermediate, for older macOS
		}
		if ip := net.ParseIP(name); ip != nil {
			t.IPAddresses = []net.IP{ip}
		} else {
			t.DNSNames = []string{name}
		}
		if p, err = issue(path, t, ca); err != nil {
			return nil, nil, err
		}
	}
	return p.cPEM, p.keyBytes, nil
}

// ClientCertificate makes a certificate and key for a client of our OpenVPN
// servers. Nobody keeps the key but the client. The name decides who it is, and the
// configuration says which names count, so the certificate itself has no early end.
func ClientCertificate(dir, name string) (ca, cert, key []byte, err error) {
	p, err := authority(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     p.cert.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, p.cert, &k.PublicKey, p.key)
	if err != nil {
		return nil, nil, nil, err
	}
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, nil, err
	}
	return p.cPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}
