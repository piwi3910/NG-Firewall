package decrypt

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

const (
	authorityYears = 10
	maxMinted      = 4096
	// mintedFor limits the validity of the certificates we make. Apple refuses
	// more than 825 days, also for authorities that the user added.
	mintedFor = 90 * 24 * time.Hour
)

func serial() *big.Int {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[0] &= 0x7f
	b[0] |= 0x40
	return new(big.Int).SetBytes(b)
}

// NewAuthority makes a certificate authority for a firewall with this name. It
// returns the certificate and the key in PEM format.
func NewAuthority(host string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	n := serial()
	t := &x509.Certificate{
		SerialNumber: n,
		// The number tells several firewalls, or several installations, apart.
		Subject:               pkix.Name{Organization: []string{"Kuvryn Guard"}, CommonName: fmt.Sprintf("Kuvryn Guard %s inspection %x", host, n.Bytes()[:3])},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().AddDate(authorityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: k})
	return b.Bytes(), nil
}

// ParseAuthority reads what NewAuthority wrote.
func ParseAuthority(b []byte) (*x509.Certificate, crypto.Signer, error) {
	pair, err := tls.X509KeyPair(b, b)
	if err != nil {
		return nil, nil, err
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok || !pair.Leaf.IsCA {
		return nil, nil, errors.New("this is not a certificate authority")
	}
	return pair.Leaf, key, nil
}

// Fingerprint returns the SHA-256 fingerprint of c, the way devices show it.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// issuer makes certificates that look like those of the servers.
type issuer struct {
	ca    *x509.Certificate
	key   crypto.Signer
	chain [][]byte          // of ca and its own issuers
	from  []byte            // the authority in PEM format
	own   *ecdsa.PrivateKey // of all the certificates it makes

	mu   sync.Mutex
	made map[[32]byte]*tls.Certificate
}

func newIssuer(authority []byte) (*issuer, error) {
	ca, key, err := ParseAuthority(authority)
	if err != nil {
		return nil, err
	}
	i := &issuer{ca: ca, key: key, from: authority, made: map[[32]byte]*tls.Certificate{}}
	for p, rest := pem.Decode(authority); p != nil; p, rest = pem.Decode(rest) {
		if p.Type == "CERTIFICATE" {
			i.chain = append(i.chain, p.Bytes)
		}
	}
	i.own, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return i, err
}

// certificate returns a certificate with the names of real. The client checks
// those names itself.
func (i *issuer) certificate(real *x509.Certificate) (*tls.Certificate, error) {
	id := sha256.Sum256(real.Raw)
	i.mu.Lock()
	c := i.made[id]
	i.mu.Unlock()
	now := time.Now()
	if c != nil && (now.Before(c.Leaf.NotAfter.Add(-24*time.Hour)) || !real.NotAfter.After(c.Leaf.NotAfter)) {
		return c, nil
	}
	until := now.Add(mintedFor)
	for _, t := range []time.Time{real.NotAfter, i.ca.NotAfter} {
		if t.Before(until) {
			until = t
		}
	}
	// An expired certificate stays expired.
	from := now.Add(-24 * time.Hour)
	if real.NotBefore.After(from) || until.Before(from) {
		from = real.NotBefore
	}
	subject := pkix.Name{CommonName: real.Subject.CommonName, Organization: real.Subject.Organization}
	t := &x509.Certificate{
		SerialNumber: serial(), Subject: subject, NotBefore: from, NotAfter: until,
		DNSNames: real.DNSNames, IPAddresses: real.IPAddresses, EmailAddresses: real.EmailAddresses, URIs: real.URIs,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, i.ca, i.own.Public(), i.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c = &tls.Certificate{Certificate: append([][]byte{der}, i.chain...), PrivateKey: i.own, Leaf: leaf}
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.made) >= maxMinted {
		clear(i.made)
	}
	i.made[id] = c
	return c, nil
}
