// Package strong has the TLS settings of our own servers that browsers and programs
// of others connect to.
package strong

import "crypto/tls"

// suites are those of TLS 1.2 with forward secrecy and authenticated encryption, the same as
// for published websites in internal/render. Go by itself also takes AES-CBC with SHA-1. The
// suites of TLS 1.3 are all good and cannot be chosen.
var suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// Server changes c so that it only takes strong encryption, and returns it.
func Server(c *tls.Config) *tls.Config {
	c.MinVersion, c.CipherSuites = tls.VersionTLS12, suites
	return c
}
