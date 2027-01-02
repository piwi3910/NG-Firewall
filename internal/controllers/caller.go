package controllers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	callTime = 30 * time.Second
	largest  = 32 << 20
)

// ErrCertificate means that the controller shows another certificate than the
// one that was accepted. Nothing secret was sent to it.
var ErrCertificate = errors.New("the controller shows a certificate that was not accepted. Scan it again, and accept the new certificate only if you know why it changed")

var errForeign = errors.New("the answer is not from such a controller. Check the address and the type")

func fingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}

// trust checks the certificate of a controller.
func trust(c api.Controller, host string, roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 {
			return ErrCertificate
		}
		leaf := s.PeerCertificates[0]
		if want := model.Str(c.Certificate); want != "" {
			if fingerprint(leaf) == want {
				return nil
			}
			return ErrCertificate
		}
		between := x509.NewCertPool()
		for _, x := range s.PeerCertificates[1:] {
			between.AddCert(x)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: between, Roots: roots}); err != nil {
			return ErrCertificate
		}
		return nil
	}
}

// Certificate asks for the certificate of a controller, and tells whether it is
// the expected one. It sends nothing else.
func Certificate(ctx context.Context, c api.Controller) (print string, trusted bool, err error) {
	if c.Type == api.ControllerTypeSnmp {
		return "", true, nil // it has none
	}
	host, port, ok := model.ControllerAddress(c)
	if !ok {
		return "", false, errors.New("the address of the controller is not valid")
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{
		ServerName: host, MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: true, // the fingerprint is what we came for
	}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return "", false, unreachable(err)
	}
	defer conn.Close()
	s := conn.(*tls.Conn).ConnectionState()
	if len(s.PeerCertificates) == 0 {
		return "", false, errors.New("the controller shows no certificate")
	}
	return fingerprint(s.PeerCertificates[0]), trust(c, host, nil)(s) == nil, nil
}

// unreachable hides the address, which the reader knows.
func unreachable(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, ErrCertificate) {
		return ErrCertificate
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return &lost{errors.New("the controller does not answer")}
	}
	return &lost{fmt.Errorf("cannot reach the controller: %w", err)}
}

// lost is a request without an answer.
type lost struct{ error }

func (l *lost) Unwrap() error { return l.error }

func isLost(err error) bool {
	var l *lost
	return errors.As(err, &l)
}

// restarting is for the answer of a device that restarts itself. It may be gone
// before it answers.
func restarting(err error) error {
	if isLost(err) {
		return nil
	}
	return err
}

// caller sends requests to one controller.
type caller struct {
	base   string
	client *http.Client
	header http.Header
	// after sees every answer, such as for a token that changes.
	after func(*http.Response)
}

func newCaller(c api.Controller) (*caller, error) {
	host, port, ok := model.ControllerAddress(c)
	if !ok {
		return nil, errors.New("the address of the controller is not valid")
	}
	jar, _ := cookiejar.New(nil)
	return &caller{
		base: "https://" + net.JoinHostPort(host, port), header: http.Header{"User-Agent": {"Kuvryn-Guard/1.0"}},
		client: &http.Client{
			Timeout: callTime, Jar: jar,
			// Another address must not get the password.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					ServerName: host, MinVersion: tls.VersionTLS12,
					InsecureSkipVerify: true, // VerifyConnection does it
					VerifyConnection:   trust(c, host, nil),
				},
				MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}, nil
}

func (c *caller) close() { c.client.CloseIdleConnections() }

// refusal is an answer that is not a success.
type refusal struct {
	code int
	body []byte
}

func (r *refusal) Error() string {
	s := strings.Join(strings.Fields(strings.ToValidUTF8(string(r.body), "")), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	if s == "" || strings.HasPrefix(s, "<") {
		return fmt.Sprintf("the controller answered %d", r.code)
	}
	return fmt.Sprintf("the controller answered %d: %s", r.code, s)
}

func refused(err error, codes ...int) bool {
	var r *refusal
	if !errors.As(err, &r) {
		return false
	}
	for _, c := range codes {
		if r.code == c {
			return true
		}
	}
	return false
}

// do sends in, unless it is nil, and reads the answer into out, unless that is
// nil. path is already escaped.
func (c *caller) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return errors.New("the address of the controller is not valid")
	}
	for k, v := range c.header {
		r.Header[k] = v
	}
	if in != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(r)
	if err != nil {
		return unreachable(err)
	}
	// A busy service tells how long to wait.
	for range 3 {
		n, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		if resp.StatusCode != http.StatusTooManyRequests || n > 10 {
			break
		}
		_ = resp.Body.Close()
		for range max(n, 1) {
			if !pause(ctx) {
				return errors.New("the controller is too busy")
			}
		}
		if r.GetBody != nil {
			r.Body, _ = r.GetBody()
		}
		if resp, err = c.client.Do(r); err != nil {
			return unreachable(err)
		}
	}
	defer resp.Body.Close()
	if c.after != nil {
		c.after(resp)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, largest))
	if err != nil {
		return unreachable(err)
	}
	if resp.StatusCode/100 != 2 {
		return &refusal{resp.StatusCode, b}
	}
	if out == nil || len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return errForeign
	}
	return nil
}

// addresses are those of the device that this link goes to.
func (c *caller) addresses(ctx context.Context) []string {
	u, err := url.Parse(c.base)
	if err != nil {
		return nil
	}
	if net.ParseIP(u.Hostname()) != nil {
		return []string{u.Hostname()}
	}
	ctx, done := context.WithTimeout(ctx, 2*time.Second)
	defer done()
	out, _ := net.DefaultResolver.LookupHost(ctx, u.Hostname())
	return out
}
