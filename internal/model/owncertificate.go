package model

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"regexp"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

var pemRE = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END ([A-Z0-9 ]+)-----`)

// readPEM reads PEM blocks, also when their line breaks got lost on the way
// through an input field.
func readPEM(s string) []*pem.Block {
	var out []*pem.Block
	for _, m := range pemRE.FindAllStringSubmatch(s, -1) {
		if b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(m[2]), "")); err == nil && m[1] == m[3] {
			out = append(out, &pem.Block{Type: m[1], Bytes: b})
		}
	}
	return out
}

// OwnCertificate returns a certificate that the user brought, with its key, in
// the PEM format that servers read.
func OwnCertificate(x api.Certificate) ([]byte, *x509.Certificate, error) {
	var chain, key bytes.Buffer
	for _, b := range readPEM(Str(x.Chain)) {
		if b.Type == "CERTIFICATE" {
			_ = pem.Encode(&chain, b)
		}
	}
	if chain.Len() == 0 {
		return nil, nil, errors.New("there is no certificate in PEM format, which starts with -----BEGIN CERTIFICATE-----")
	}
	for _, b := range readPEM(Str(x.Key)) {
		if strings.HasSuffix(b.Type, "PRIVATE KEY") && b.Type != "ENCRYPTED PRIVATE KEY" {
			_ = pem.Encode(&key, b)
		}
	}
	if key.Len() == 0 {
		return nil, nil, errors.New("there is no private key in PEM format without a password")
	}
	pair, err := tls.X509KeyPair(chain.Bytes(), key.Bytes())
	if err != nil {
		return nil, nil, errors.New("the certificate and the private key do not belong together, or are damaged")
	}
	return append(chain.Bytes(), key.Bytes()...), pair.Leaf, nil
}

// CertificateNames returns the names that a certificate is good for.
func CertificateNames(x api.Certificate) []string {
	if x.Challenge != api.CertificateChallengeUpload {
		return x.Domains
	}
	if _, leaf, err := OwnCertificate(x); err == nil {
		return leaf.DNSNames
	}
	return nil
}

func (v *checker) ownCertificate(x api.Certificate, p func(string) []string) {
	if len(x.Domains) > 0 {
		v.add(p("domains"), "The names of your own certificate are in it. Leave this empty")
	}
	if Str(x.Zone) != "" || Str(x.DnsAccount) != "" {
		v.add(p("challenge"), "Your own certificate needs no zone and no DNS account")
	}
	if _, _, err := OwnCertificate(x); err != nil {
		field := "chain"
		if strings.Contains(err.Error(), "private key") {
			field = "key"
		}
		v.add(p(field), "%s", strings.ToUpper(err.Error()[:1])+err.Error()[1:])
	}
}
