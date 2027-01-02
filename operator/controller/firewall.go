package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Reasons why an object is not ready, shown in the status.
const (
	reasonSettings     = "BadConnectionSettings"
	reasonUnreachable  = "FirewallUnreachable"
	reasonUnauthorized = "FirewallRefusedToken"
	reasonMissing      = "NoSuchObject"
	reasonNotDynamic   = "ObjectNotDynamic"
	reasonRefused      = "FirewallRefusedUpdate"
	reasonSources      = "SourcesUnavailable"
	reasonTaken        = "ObjectNameTaken"
	reasonSynced       = "Synced"
)

// failure is an error with a reason for the status.
type failure struct{ reason, message string }

func (f *failure) Error() string { return f.message }

func failed(reason, format string, args ...any) error {
	return &failure{reason, fmt.Sprintf(format, args...)}
}

func reasonOf(err error) string {
	var f *failure
	if errors.As(err, &f) {
		return f.reason
	}
	return reasonSources
}

// Firewall talks to the API of one firewall. Dir is a mounted secret with the
// files url and token, and optionally ca.crt and server-name. They are read
// again for every use, so a new token works without a restart.
type Firewall struct {
	Dir string

	files  []byte
	client *api.ClientWithResponses
}

func (f *Firewall) connect() (*api.ClientWithResponses, error) {
	read := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(f.Dir, name))
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return strings.TrimSpace(string(b)), err
	}
	var v [4]string
	for i, name := range []string{"url", "token", "ca.crt", "server-name"} {
		var err error
		if v[i], err = read(name); err != nil {
			return nil, failed(reasonSettings, "Cannot read %s of the firewall secret: %v", name, err)
		}
	}
	base, token, ca, server := v[0], v[1], v[2], v[3]
	files := []byte(strings.Join(v[:], "\x00"))
	if f.client != nil && bytes.Equal(files, f.files) {
		return f.client, nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, failed(reasonSettings, "The url in the firewall secret must look like https://192.168.1.1:4443")
	}
	if token == "" {
		return nil, failed(reasonSettings, "The firewall secret has no token")
	}
	conf := &tls.Config{ServerName: server, MinVersion: tls.VersionTLS12}
	if ca != "" {
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM([]byte(ca)) {
			return nil, failed(reasonSettings, "The ca.crt in the firewall secret is not a PEM certificate")
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = conf
	hc := &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
		// Port 443 of the firewall leads to the port of the API. Never carry the token
		// to another host.
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" || r.URL.Hostname() != u.Hostname() || len(via) > 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	c, err := api.NewClientWithResponses(strings.TrimRight(base, "/")+"/api/v1", api.WithHTTPClient(hc),
		api.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+token)
			return nil
		}))
	if err != nil {
		return nil, failed(reasonSettings, "%v", err)
	}
	if f.client != nil {
		if old, ok := f.client.ClientInterface.(*api.Client); ok {
			if hc, ok := old.Client.(*http.Client); ok {
				hc.CloseIdleConnections()
			}
		}
	}
	f.client, f.files = c, files
	return c, nil
}

func unreachable(err error) error {
	var ce *tls.CertificateVerificationError
	if errors.As(err, &ce) {
		return failed(reasonUnreachable, "The certificate of the firewall is not trusted: %v. Put it in ca.crt of the firewall secret, and the name it is for in server-name", ce.Err)
	}
	return failed(reasonUnreachable, "Cannot reach the firewall: %v", err)
}

// refused explains an answer other than success.
func refused(status int, e *api.Error, name string) error {
	msg := http.StatusText(status)
	if e != nil {
		msg = e.Message
	}
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return failed(reasonUnauthorized, "The firewall does not accept the token: %s. It needs the role updater", msg)
	case http.StatusNotFound:
		return missing(name)
	case http.StatusConflict:
		return notDynamic(name)
	}
	return failed(reasonRefused, "The firewall answered %d: %s", status, msg)
}

func missing(name string) error {
	return failed(reasonMissing, "The firewall has no address object %s. Commit this there: set address %s type dynamic", name, name)
}

func notDynamic(name string) error {
	return failed(reasonNotDynamic, "The address object %s on the firewall is not of the type dynamic, so it is left alone", name)
}

// holds says whether the object has exactly these ranges now. want must be
// merged and sorted, as the firewall reports them. all is false if the firewall
// did not report all of its ranges, so the rest can be different.
func (f *Firewall) holds(ctx context.Context, name string, want []string) (same, all bool, err error) {
	c, err := f.connect()
	if err != nil {
		return false, false, err
	}
	r, err := c.GetObjectsWithResponse(ctx)
	if err != nil {
		return false, false, unreachable(err)
	}
	if r.JSON200 == nil {
		return false, false, refused(r.StatusCode(), r.JSONDefault, name)
	}
	i := slices.IndexFunc(*r.JSON200, func(o api.ObjectStatus) bool { return o.Name == name })
	if i < 0 {
		return false, false, missing(name)
	}
	o := (*r.JSON200)[i]
	if o.Type != string(api.AddressTypeDynamic) {
		return false, false, notDynamic(name)
	}
	// Only the first ranges are reported, together with the number of all.
	same = o.Count == len(want) && len(o.Entries) <= len(want) && slices.Equal(o.Entries, want[:len(o.Entries)])
	return same, len(o.Entries) == o.Count, nil
}

func (f *Firewall) replace(ctx context.Context, name string, entries []string, ttlMinutes int) error {
	c, err := f.connect()
	if err != nil {
		return err
	}
	body := api.ObjectContents{Entries: entries}
	if ttlMinutes > 0 {
		body.TtlMinutes = &ttlMinutes
	}
	r, err := c.ReplaceObjectWithResponse(ctx, name, body)
	if err != nil {
		return unreachable(err)
	}
	if r.JSON200 == nil {
		return refused(r.StatusCode(), r.JSONDefault, name)
	}
	return nil
}
