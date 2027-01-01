package model

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"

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
