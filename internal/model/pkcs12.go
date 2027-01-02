package model

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// ErrPassword means that a file needs another password.
var ErrPassword = errors.New("the password does not fit this file")

// ReadPair reads a certificate, those of its issuers and the key from a file: PEM
// text, or a .pfx file as Windows makes it.
func ReadPair(b []byte, password string) (*tls.Certificate, error) {
	if bytes.Contains(b, []byte("-----BEGIN ")) {
		return Pair(string(b), string(b))
	}
	key, leaf, issuers, err := pkcs12.DecodeChain(b, password)
	if errors.Is(err, pkcs12.ErrIncorrectPassword) {
		return nil, ErrPassword
	} else if err != nil {
		return nil, errors.New("this is not a .pfx file with a certificate and its key")
	}
	k, ok := key.(crypto.Signer)
	if !ok {
		return nil, KeyError("this kind of key does not work for a certificate")
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	chain := [][]byte{leaf.Raw}
	for _, c := range issuers {
		chain = append(chain, c.Raw)
	}
	return Pair(certPEM(chain...), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
}

// SplitPEM writes a certificate with those of its issuers, and its key.
func SplitPEM(c *tls.Certificate) (chain, key string, err error) {
	k, ok := c.PrivateKey.(crypto.Signer)
	if !ok {
		return "", "", errors.New("there is no key")
	}
	key, err = keyPEM(k)
	return certPEM(c.Certificate...), key, err
}

// ClientCertificate makes a certificate with which a device shows who it is, as a
// file with its key. The firewall keeps neither.
func ClientCertificate(by *tls.Certificate, name, password string, days int) ([]byte, error) {
	now := time.Now()
	if !now.Before(by.Leaf.NotAfter) {
		return nil, errors.New("the authority has expired itself")
	}
	k, err := NewKey(nil)
	if err != nil {
		return nil, err
	}
	until := now.AddDate(0, 0, days)
	if by.Leaf.NotAfter.Before(until) {
		until = by.Leaf.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: newSerial(), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: until,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, by.Leaf, k.Public(), by.PrivateKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	var issuers []*x509.Certificate
	for _, b := range by.Certificate {
		x, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, err
		}
		issuers = append(issuers, x)
	}
	// The older way of encrypting, because phones and Macs refuse the newer one.
	return pkcs12.LegacyDES.Encode(k, leaf, issuers, password)
}
