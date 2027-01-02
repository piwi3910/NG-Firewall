package model

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var armor = regexp.MustCompile(`-----(BEGIN|END) CERTIFICATE-----`)

// Certificate reads a certificate from PEM or plain base64, with or without
// line breaks. It returns the bytes in base64.
func Certificate(s string) (string, error) {
	b64 := strings.Join(strings.Fields(armor.ReplaceAllString(s, "")), "")
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(der) == 0 {
		return "", errors.New("this is not a certificate")
	}
	_, err = x509.ParseCertificate(der)
	return b64, err
}

// KeyError is a mistake in a private key and not in the certificate.
type KeyError string

func (e KeyError) Error() string { return string(e) }

var pemBlock = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END ([A-Z0-9 ]+)-----`)

// blocks reads PEM text, also when its line breaks were lost on the way.
func blocks(s string) []*pem.Block {
	var out []*pem.Block
	for _, m := range pemBlock.FindAllStringSubmatch(s, -1) {
		if m[1] != m[3] {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(m[2]), ""))
		if err != nil || len(der) == 0 {
			der = nil
		}
		out = append(out, &pem.Block{Type: m[1], Bytes: der})
	}
	return out
}

// Pair reads a certificate with those of its issuers, and its key. The files that
// authorities send differ, so the order does not matter and the key may stand in
// the same text.
func Pair(chain, key string) (*tls.Certificate, error) {
	var certs []*x509.Certificate
	for _, b := range blocks(chain) {
		if b.Type != "CERTIFICATE" && b.Type != "X509 CERTIFICATE" && b.Type != "TRUSTED CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("one of these certificates is damaged. Copy the file again, from BEGIN to END")
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("enter the certificate as text that starts with -----BEGIN CERTIFICATE-----")
	}
	private, err := privateKey(key)
	if err != nil {
		return nil, err
	}
	own := slices.IndexFunc(certs, func(c *x509.Certificate) bool {
		public, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		return ok && public.Equal(private.Public())
	})
	if own < 0 {
		return nil, KeyError("this key does not belong to the certificate")
	}
	out := &tls.Certificate{PrivateKey: private, Leaf: certs[own]}
	// Each certificate is followed by that of its issuer.
	for c := certs[own]; c != nil && len(out.Certificate) < len(certs); {
		out.Certificate = append(out.Certificate, c.Raw)
		i := slices.IndexFunc(certs, func(o *x509.Certificate) bool {
			return !slices.ContainsFunc(out.Certificate, func(raw []byte) bool { return slices.Equal(raw, o.Raw) }) && c.CheckSignatureFrom(o) == nil
		})
		if i < 0 {
			break
		}
		c = certs[i]
	}
	return out, nil
}

func privateKey(s string) (crypto.Signer, error) {
	for _, b := range blocks(s) {
		if b.Type == "ENCRYPTED PRIVATE KEY" {
			return nil, errEncrypted
		}
		if !strings.HasSuffix(b.Type, "PRIVATE KEY") {
			continue
		}
		if b.Bytes == nil && strings.Contains(s, "Proc-Type:") {
			return nil, errEncrypted
		}
		var key any
		var err error
		if key, err = x509.ParsePKCS8PrivateKey(b.Bytes); err != nil {
			if key, err = x509.ParsePKCS1PrivateKey(b.Bytes); err != nil {
				key, err = x509.ParseECPrivateKey(b.Bytes)
			}
		}
		if err != nil {
			return nil, KeyError("this key is damaged. Copy the file again, from BEGIN to END")
		}
		switch k := key.(type) {
		case *rsa.PrivateKey:
			return k, nil
		case *ecdsa.PrivateKey:
			return k, nil
		case ed25519.PrivateKey:
			return k, nil
		}
		return nil, KeyError("this kind of key does not work for a certificate")
	}
	return nil, KeyError("enter the private key as text that starts with -----BEGIN PRIVATE KEY-----")
}

const errEncrypted = KeyError("this key is protected with a password. Remove that first, with: openssl pkey -in old.key -out new.key")

// PairPEM writes a certificate and its key the way that the proxy reads them.
func PairPEM(c *tls.Certificate) ([]byte, error) {
	var out []byte
	for _, raw := range c.Certificate {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...), nil
}

// CertificateNames lists the domain names of a certificate. An uploaded one has
// them inside.
func CertificateNames(x api.Certificate) []string {
	if x.Challenge != FromUpload && (x.Challenge != FromRequest || Str(x.Chain) == "") {
		return x.Domains
	}
	if c, err := Pair(Str(x.Chain), Str(x.Key)); err == nil {
		return LeafNames(c.Leaf)
	}
	return nil
}

// LeafNames lists the domain names in a certificate.
func LeafNames(c *x509.Certificate) []string {
	out := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	if len(out) == 0 && HostName(c.Subject.CommonName) {
		return []string{c.Subject.CommonName}
	}
	return out
}
