package decrypt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	// How long the look at a certificate counts. One in disorder may be put
	// right at any time.
	goodFor = 10 * time.Minute
	badFor  = 30 * time.Second
	maxSeen = 10_000
	// ownWithin is how long visitors wait after a start until the certificates
	// are here.
	ownWithin = 5 * time.Second
)

type examined struct {
	server netip.AddrPort
	host   string
}

type verdict struct {
	bad, unknown string
	until        time.Time
}

// examine checks the certificate of a server, as a browser would, on a
// connection of its own. It returns what is wrong with it, or why nobody can
// tell, and whether raw was used for that.
func (p *Proxy) examine(ctx context.Context, raw net.Conn, to netip.AddrPort, h hello) (bad, unknown string, used bool) {
	k := examined{to, strings.ToLower(strings.TrimSuffix(h.name, "."))}
	p.mu.Lock()
	v, ok := p.seen[k]
	p.mu.Unlock()
	if ok && time.Now().Before(v.until) {
		return v.bad, v.unknown, false
	}
	checked := false
	s := tls.Client(raw, &tls.Config{
		ServerName: h.name, NextProtos: h.protocols, MinVersion: tls.VersionTLS10, //nolint:gosec // only to look
		InsecureSkipVerify: true, //nolint:gosec // checked below
		VerifyConnection: func(st tls.ConnectionState) error {
			checked = true
			bad, unknown = p.judge(st.PeerCertificates, k.host)
			return nil
		},
	})
	ctx, cancel := context.WithTimeout(ctx, handshakeWithin)
	defer cancel()
	// Its result does not matter once the certificate was seen: a server that
	// wants one from the client refuses only then. What it cannot prove to own,
	// the client notices.
	if err := s.HandshakeContext(ctx); !checked && err != nil {
		unknown = reasonHandshake
	}
	v = verdict{bad, unknown, time.Now().Add(goodFor)}
	if bad+unknown != "" {
		v.until = time.Now().Add(badFor)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.seen) >= maxSeen {
		clear(p.seen)
	}
	p.seen[k] = v
	return bad, unknown, true
}

// judge returns what is wrong with a certificate, or why that is not clear.
func (p *Proxy) judge(chain []*x509.Certificate, host string) (bad, unknown string) {
	leaf, between := chain[0], x509.NewCertPool()
	for _, c := range chain[1:] {
		between.AddCert(c)
	}
	now := time.Now()
	if now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return reasonExpired, ""
	}
	if host != "" && leaf.VerifyHostname(host) != nil {
		return reasonName, ""
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: p.roots, Intermediates: between})
	if err == nil {
		return "", ""
	}
	last := chain[len(chain)-1]
	if errors.As(err, new(x509.UnknownAuthorityError)) && string(last.RawIssuer) != string(last.RawSubject) && len(last.IssuingCertificateURL) > 0 {
		// Many servers forget the certificate in the middle. Browsers download
		// it from the address in the other one, so they do not mind.
		return "", reasonIncomplete
	}
	return reasonUntrusted, ""
}

// ownCertificates are those of this firewall, for our own servers.
type ownCertificates struct{ list []*tls.Certificate }

// Own sets the certificates of our own servers, each with its key as PEM.
func (p *Proxy) Own(pems [][]byte) {
	o := &ownCertificates{}
	for _, b := range pems {
		c, err := tls.X509KeyPair(b, b)
		if err != nil {
			slog.Error("a certificate for our own servers is not usable", "error", err)
			continue
		}
		o.list = append(o.list, &c)
	}
	p.own.Store(o)
}

// ownFor returns the certificate to show in place of a server of ours: the very
// same, or another one for the name that the visitor asked for.
func (p *Proxy) ownFor(host string, leaf *x509.Certificate) *tls.Certificate {
	o := p.own.Load()
	for end := time.Now().Add(ownWithin); o == nil && time.Now().Before(end); o = p.own.Load() {
		time.Sleep(50 * time.Millisecond)
	}
	if o == nil {
		return nil
	}
	for _, c := range o.list {
		if c.Leaf.Equal(leaf) {
			return c
		}
	}
	for _, c := range o.list {
		if now := time.Now(); c.Leaf.VerifyHostname(host) == nil && now.Before(c.Leaf.NotAfter) && now.After(c.Leaf.NotBefore) {
			return c
		}
	}
	return nil
}

// inside returns the addresses for the connection between the two halves, when
// the visitor's own has the real ones. No two connections can be the same.
func (s *Settings) inside(from, to netip.AddrPort) (netip.AddrPort, netip.AddrPort, int) {
	return from, netip.AddrPortFrom(to.Addr(), uint16(s.Inside)), s.Inside
}
