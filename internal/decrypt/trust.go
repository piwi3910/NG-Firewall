package decrypt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/model"
)

// trust shows a certificate of the authority to browsers. When a page can load
// something from there, the device trusts the authority.
type trust struct {
	mu     sync.Mutex
	file   string // the authority it was made from
	issuer *issuer
}

func (m *Manager) trustIssuer() (*issuer, error) {
	b, err := os.ReadFile(filepath.Join(m.dir, AuthorityFile))
	if err != nil {
		return nil, err
	}
	m.trust.mu.Lock()
	defer m.trust.mu.Unlock()
	if m.trust.issuer == nil || m.trust.file != string(b) {
		ca, key, err := ParseAuthority(b)
		if err != nil {
			return nil, err
		}
		i, err := newIssuer(ca, key)
		if err != nil {
			return nil, err
		}
		m.trust.issuer, m.trust.file = i, string(b)
	}
	return m.trust.issuer, nil
}

// trustCertificate makes a certificate for whatever name or address of the
// firewall a browser used.
func (m *Manager) trustCertificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	i, err := m.trustIssuer()
	if err != nil {
		return nil, err
	}
	name := h.ServerName
	like := &x509.Certificate{DNSNames: []string{name}, NotAfter: time.Now().Add(2 * mintedFor)}
	if name == "" {
		a := unmap(h.Conn.LocalAddr()).Addr()
		name, like.DNSNames, like.IPAddresses = a.String(), nil, []net.IP{a.AsSlice()}
	}
	like.Raw = []byte(name) // tells them apart
	like.Subject.CommonName = name
	return i.certificate(like)
}

// ServeTrust answers browsers that try whether they trust the authority, until
// ctx ends. It opens its port once there is an authority.
func (m *Manager) ServeTrust(ctx context.Context) {
	for {
		if _, err := os.Stat(filepath.Join(m.dir, AuthorityFile)); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	s := &http.Server{
		Addr: ":" + strconv.Itoa(model.TrustPort), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		MaxHeaderBytes: 16 << 10, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelDebug), // a device without trust is no error
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: m.trustCertificate},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	context.AfterFunc(ctx, func() { _ = s.Close() })
	if err := s.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("devices cannot check whether they trust the certificate", "error", err)
	}
}
