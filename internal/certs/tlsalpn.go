package certs

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
)

// TLSChallenge answers an authority that proves a name through port 443. It
// listens only while a request is on its way. Connections reach it from the
// rules, from the proxy, or on the port of the web interface through Config.
type TLSChallenge struct {
	Address string

	mu     sync.Mutex
	proofs map[string]*tls.Certificate // by name
	stop   func() error
}

// Config is for tls.Config.GetConfigForClient. It returns nil for everyone but an
// authority that asks for a proof.
func (t *TLSChallenge) Config(h *tls.ClientHelloInfo) (*tls.Config, error) {
	if !slices.Contains(h.SupportedProtos, tlsalpn01.ACMETLS1Protocol) {
		return nil, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.proofs[strings.ToLower(h.ServerName)]
	if c == nil {
		return nil, errors.New("no proof is wanted for this name")
	}
	return &tls.Config{Certificates: []tls.Certificate{*c}, NextProtos: []string{tlsalpn01.ACMETLS1Protocol}, MinVersion: tls.VersionTLS12}, nil
}

// Present implements challenge.Provider.
func (t *TLSChallenge) Present(_ context.Context, domain, _, keyAuth string) error {
	c, err := tlsalpn01.ChallengeCert(domain, keyAuth)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stop == nil {
		l, err := net.Listen("tcp", t.Address)
		if err != nil {
			return err
		}
		t.stop = l.Close
		go t.serve(l)
	}
	if t.proofs == nil {
		t.proofs = map[string]*tls.Certificate{}
	}
	t.proofs[strings.ToLower(domain)] = c
	return nil
}

// CleanUp implements challenge.Provider.
func (t *TLSChallenge) CleanUp(_ context.Context, domain, _, _ string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.proofs, strings.ToLower(domain))
	if len(t.proofs) > 0 || t.stop == nil {
		return nil
	}
	err := t.stop()
	t.stop = nil
	return err
}

func (t *TLSChallenge) serve(l net.Listener) {
	conf := &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		c, err := t.Config(h)
		if c == nil && err == nil {
			err = errors.New("only a certificate authority is answered here")
		}
		return c, err
	}}
	many := make(chan struct{}, 50) // anyone can connect
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		many <- struct{}{}
		go func() {
			defer func() { <-many }()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			// The handshake is the whole proof.
			_ = tls.Server(c, conf).Handshake()
		}()
	}
}
