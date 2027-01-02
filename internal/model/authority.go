package model

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// The ways to get a certificate that need no ACME authority.
const (
	FromUpload     api.CertificateChallenge = "upload"
	FromOwn        api.CertificateChallenge = "own-authority"
	FromRequest    api.CertificateChallenge = "request"
	FromSelf       api.CertificateChallenge = "self-signed"
	authorityYears                          = 10
	// signedFor is how long a certificate is good that the firewall signs. Apple
	// and browsers refuse much longer ones.
	signedFor = 397 * 24 * time.Hour
)

// Requested says whether an ACME authority issues x.
func Requested(x api.Certificate) bool {
	return !slices.Contains([]api.CertificateChallenge{FromUpload, FromOwn, FromRequest, FromSelf}, x.Challenge)
}

// Brought says whether a person renews x and not the firewall.
func Brought(x api.Certificate) bool { return x.Challenge == FromUpload || x.Challenge == FromRequest }

// AuthorityNamed finds an authority.
func AuthorityNamed(c Config, name string) (api.CertificateAuthority, bool) {
	l := List(c.Authorities)
	if i := slices.IndexFunc(l, func(a api.CertificateAuthority) bool { return a.Name == name }); i >= 0 && name != "" {
		return l[i], true
	}
	return api.CertificateAuthority{}, false
}

// AcmeOf returns the account that x is requested with.
func AcmeOf(c Config, x api.Certificate) api.Acme {
	if a, ok := AuthorityNamed(c, Str(x.Authority)); ok {
		return api.Acme{Email: a.Email, AcceptTerms: a.AcceptTerms, Directory: a.Directory, ExternalKeyId: a.ExternalKeyId, ExternalKey: a.ExternalKey}
	}
	if c.Acme != nil {
		return *c.Acme
	}
	return api.Acme{}
}

// NewKey makes a private key.
func NewKey(t *api.KeyType) (crypto.Signer, error) {
	kind := api.KeyType("")
	if t != nil {
		kind = *t
	}
	switch kind {
	case "ec384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func keyPEM(k crypto.Signer) (string, error) {
	b, err := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})), err
}

func certPEM(der ...[]byte) string {
	var b strings.Builder
	for _, d := range der {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: d})
	}
	return b.String()
}

func newSerial() *big.Int {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[0] = b[0]&0x3f | 0x40
	return new(big.Int).SetBytes(b)
}

// NewAuthority makes the certificate and key of an authority, as PEM.
func NewAuthority(name string, t *api.KeyType) (chain, key string, err error) {
	k, err := NewKey(t)
	if err != nil {
		return "", "", err
	}
	n := newSerial()
	x := &x509.Certificate{
		SerialNumber: n,
		// The number tells authorities with the same name apart.
		Subject:               pkix.Name{Organization: []string{"Kuvryn Guard"}, CommonName: name + " " + hex.EncodeToString(n.Bytes()[:3])},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().AddDate(authorityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, x, x, k.Public(), k)
	if err != nil {
		return "", "", err
	}
	key, err = keyPEM(k)
	return certPEM(der), key, err
}

// Authority reads the certificate, with those of its issuers, and the key of an
// own authority.
func Authority(a api.CertificateAuthority) (*tls.Certificate, error) {
	p, err := Pair(Str(a.Chain), Str(a.Key))
	if err != nil {
		return nil, err
	}
	if !p.Leaf.IsCA || p.Leaf.KeyUsage != 0 && p.Leaf.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("this certificate may not sign others. An authority needs one that is made for that")
	}
	return p, nil
}

// sans splits names and addresses the way a certificate has them.
func sans(names []string) (main string, dns []string, ips []net.IP) {
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	if len(names) > 0 && len(names[0]) <= 64 {
		main = names[0]
	}
	return main, dns, ips
}

// SignCertificate makes a certificate for x with a new key. Without an authority it
// is signed by itself.
func SignCertificate(x api.Certificate, by *tls.Certificate) ([]byte, error) {
	k, err := NewKey(x.KeyType)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	main, dns, ips := sans(x.Domains)
	usage := x509.KeyUsageDigitalSignature
	if _, old := k.(*rsa.PrivateKey); old {
		usage |= x509.KeyUsageKeyEncipherment
	}
	t := &x509.Certificate{
		SerialNumber: newSerial(), Subject: pkix.Name{CommonName: main}, DNSNames: dns, IPAddresses: ips,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(signedFor), BasicConstraintsValid: true, KeyUsage: usage,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 8, 2, 2}}, // IKE intermediate, for older macOS
	}
	parent, signer := t, k
	var chain [][]byte
	if by != nil {
		parent, signer, chain = by.Leaf, by.PrivateKey.(crypto.Signer), by.Certificate
		if !now.Before(parent.NotAfter) {
			return nil, errors.New("the authority has expired itself")
		}
		if parent.NotAfter.Before(t.NotAfter) {
			t.NotAfter = parent.NotAfter
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, k.Public(), signer)
	if err != nil {
		return nil, err
	}
	key, err := keyPEM(k)
	return []byte(certPEM(append([][]byte{der}, chain...)...) + key), err
}

// SigningRequest is what the authority of a company needs to make x, as PEM.
func SigningRequest(x api.Certificate) ([]byte, error) {
	k, err := privateKey(Str(x.Key))
	if err != nil {
		return nil, err
	}
	main, dns, ips := sans(x.Domains)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: main}, DNSNames: dns, IPAddresses: ips}, k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), err
}

// makeAuthorities fills in the keys of own authorities and of signing requests.
func makeAuthorities(c *Config) bool {
	made := false
	for i := range List(c.Authorities) {
		a := &(*c.Authorities)[i]
		if a.Type == "own" && Str(a.Chain) == "" && Str(a.Key) == "" {
			if chain, key, err := NewAuthority(a.Name, a.KeyType); err == nil {
				a.Chain, a.Key, made = &chain, &key, true
			}
		}
	}
	for i := range List(c.Certificates) {
		x := &(*c.Certificates)[i]
		if x.Challenge == FromRequest && Str(x.Key) == "" {
			if k, err := NewKey(x.KeyType); err == nil {
				if key, err := keyPEM(k); err == nil {
					x.Key, made = &key, true
				}
			}
		}
	}
	return made
}

// takeAuthorities fills in what makeAuthorities would make with what from has.
func takeAuthorities(c *Config, from Config) {
	for i := range List(c.Authorities) {
		a := &(*c.Authorities)[i]
		if o, ok := AuthorityNamed(from, a.Name); ok && a.Type == "own" && o.Type == "own" && Str(a.Chain) == "" && Str(a.Key) == "" {
			a.Chain, a.Key = o.Chain, o.Key
		}
	}
	for i := range List(c.Certificates) {
		x := &(*c.Certificates)[i]
		for _, o := range List(from.Certificates) {
			if o.Name == x.Name && x.Challenge == FromRequest && o.Challenge == FromRequest && Str(x.Key) == "" {
				x.Key = o.Key
			}
		}
	}
}

// RadiusName is the name in the certificate of the RADIUS server.
func RadiusName(c Config) string {
	if c.Radius != nil {
		if x, ok := CertificateNamed(c, Str(c.Radius.Certificate)); ok {
			if n := CertificateNames(x); len(n) > 0 {
				return n[0]
			}
		}
	}
	return RadiusServer
}

// CertificateNamed finds a certificate.
func CertificateNamed(c Config, name string) (api.Certificate, bool) {
	for _, x := range List(c.Certificates) {
		if x.Name == name && name != "" {
			return x, true
		}
	}
	return api.Certificate{}, false
}

// Inspection returns the own authority that signs for opened connections, or nil
// for the one that the firewall made.
func Inspection(c Config) *api.CertificateAuthority {
	if c.Decryption == nil {
		return nil
	}
	if a, ok := AuthorityNamed(c, Str(c.Decryption.Authority)); ok && a.Type == "own" {
		return &a
	}
	return nil
}

// certificateID names the files of certificates that need no ACME authority.
func certificateID(c Config, x api.Certificate, names []string) string {
	parts := append([]string{string(x.Challenge), kindOf(x.KeyType)}, names...)
	switch x.Challenge {
	case FromOwn:
		a, _ := AuthorityNamed(c, Str(x.Authority))
		parts = append(parts, Str(a.Chain))
	case FromRequest:
		parts = append(parts, Str(x.Chain), Str(x.Key))
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(h[:12])
}

func kindOf(t *api.KeyType) string {
	if t == nil || *t == "ec256" {
		return ""
	}
	return string(*t)
}

func (v *checker) keyType(t *api.KeyType, path []string) {
	if t != nil && *t != "" && !slices.Contains([]api.KeyType{"ec256", "ec384", "rsa2048", "rsa4096"}, *t) {
		v.add(path, "%q is not a kind of key", *t)
	}
}

// acme checks the account at an ACME authority. Its settings are below path.
func (v *checker) acme(m api.Acme, path ...string) {
	p := func(f string) []string { return append(slices.Clone(path), f) }
	if s := Str(m.Email); s != "" && !mailRE.MatchString(s) {
		v.add(p("email"), "%q is not an email address", s)
	}
	if s := Str(m.Directory); s != "" && (!strings.HasPrefix(s, "https://") || strings.ContainsAny(s, " \t")) {
		v.add(p("directory"), "Enter an https address")
	}
	if (Str(m.ExternalKeyId) == "") != (Str(m.ExternalKey) == "") {
		v.add(p("externalKeyId"), "Enter both the key ID and the key that the authority gave you")
	}
}

func (v *checker) authorities() map[string]api.CertificateAuthority {
	all := keys(v, "authorities", List(v.c.Authorities), func(a api.CertificateAuthority) string { return a.Name }, nameRE, nameRule)
	for _, a := range List(v.c.Authorities) {
		p := func(f string) []string { return at("authorities", a.Name, f) }
		v.keyType(a.KeyType, p("keyType"))
		switch a.Type {
		case "acme":
			v.acme(api.Acme{Email: a.Email, Directory: a.Directory, ExternalKeyId: a.ExternalKeyId, ExternalKey: a.ExternalKey}, "authorities", a.Name)
			if Str(a.Chain) != "" || Str(a.Key) != "" || kindOf(a.KeyType) != "" {
				v.add(p("type"), "Only an own authority has a certificate and a key here")
			}
		case "own":
			if Str(a.Directory) != "" || Str(a.Email) != "" || Bool(a.AcceptTerms) || Str(a.ExternalKeyId) != "" || Str(a.ExternalKey) != "" {
				v.add(p("type"), "An own authority has no address, email, terms and key ID")
			}
			if _, err := Authority(a); err != nil {
				v.pairError(err, p)
			}
		default:
			v.add(p("type"), "%q is not a type", a.Type)
		}
	}
	return all
}

func (v *checker) pairError(err error, p func(string) []string) {
	f := "chain"
	var k KeyError
	if errors.As(err, &k) {
		f = "key"
	}
	v.add(p(f), "%s", err)
}

// certificateFor checks that the certificate which a setting names is there, and
// good for host unless that is empty.
func (v *checker) certificateFor(name, host string, path []string) {
	if name == "" {
		return
	}
	x, ok := CertificateNamed(v.c, name)
	if !ok {
		v.add(path, "There is no certificate named %q", name)
	} else if host != "" && !slices.ContainsFunc(CertificateNames(x), func(d string) bool { return covers(d, host) }) {
		v.add(path, "%s is not in the certificate %s", host, name)
	}
}

// CopiesCertificates says whether a service has a certificate in a file of its own,
// which is written when the configuration is applied.
func CopiesCertificates(c Config) bool {
	return Str(c.Ntp.Certificate) != "" || c.Radius != nil && Str(c.Radius.Certificate) != "" ||
		slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return Str(Ipsec(i).Certificate) != "" })
}
