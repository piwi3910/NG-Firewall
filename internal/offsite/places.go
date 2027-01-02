package offsite

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const mostAnswer = 128 << 20

func (m *Manager) open(ctx context.Context, p api.BackupPlace, r *record, key ssh.Signer) (place, error) {
	switch p.Type {
	case api.BackupPlaceTypeSftp:
		return openSFTP(ctx, p, r, key)
	case api.BackupPlaceTypeWebdav:
		return newWebDAV(p)
	case api.BackupPlaceTypeS3:
		return newS3(p)
	case api.BackupPlaceTypeFtps, api.BackupPlaceTypeFtp:
		return openFTP(ctx, p)
	case api.BackupPlaceTypeSmb:
		return openSMB(ctx, p)
	case api.BackupPlaceTypeNfs:
		return openNFS(ctx, p)
	case api.BackupPlaceTypeGoogleDrive, api.BackupPlaceTypeOnedrive, api.BackupPlaceTypeDropbox:
		return m.openCloud(ctx, p)
	}
	return nil, fmt.Errorf("unknown kind of place %q", p.Type)
}

// ---- SFTP ----

type sftpPlace struct {
	ssh    *ssh.Client
	c      *sftp.Client
	folder string
	stop   func() bool
}

func openSFTP(ctx context.Context, p api.BackupPlace, r *record, key ssh.Signer) (place, error) {
	address := model.SSHAddress(model.Str(p.Server))
	want := model.Str(p.HostKey)
	if want == "" && r.Server == address {
		want = r.HostKey
	}
	shown := ""
	conf := &ssh.ClientConfig{
		User: model.Str(p.Username),
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			shown = model.KeyLine(k)
			if w := model.PublicKey(want); w != nil && !bytes.Equal(w.Marshal(), k.Marshal()) {
				return fmt.Errorf("the server shows another key than before (%s). If it was installed again, forget the old key. Otherwise somebody may be in between", ssh.FingerprintSHA256(k))
			}
			return nil
		},
	}
	if w := model.PublicKey(want); w != nil {
		// Servers have several keys. Ask for the one we know.
		conf.HostKeyAlgorithms = []string{w.Type()}
		if w.Type() == ssh.KeyAlgoRSA {
			conf.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}
	}
	if pw := model.Str(p.Password); pw != "" {
		conf.Auth = []ssh.AuthMethod{ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
			a := make([]string, len(q))
			for i := range a {
				a[i] = pw
			}
			return a, nil
		})}
	} else {
		conf.Auth = []ssh.AuthMethod{ssh.PublicKeys(key)}
	}
	conn, err := (&net.Dialer{Timeout: 20 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	c, chans, reqs, err := ssh.NewClientConn(conn, address, conf)
	if err != nil {
		stop()
		conn.Close()
		if strings.Contains(err.Error(), "unable to authenticate") {
			err = errors.New("the server does not accept the user name with this password or key")
		}
		return nil, err
	}
	client := ssh.NewClient(c, chans, reqs)
	f, err := sftp.NewClient(client, sftp.UseConcurrentWrites(true))
	if err != nil {
		stop()
		client.Close()
		return nil, fmt.Errorf("the server offers no file transfer: %w", err)
	}
	r.HostKey, r.Server = shown, address
	folder := model.Str(p.Folder)
	if folder == "" {
		folder = "."
	}
	return &sftpPlace{client, f, folder, stop}, nil
}

func (s *sftpPlace) put(_ context.Context, name string, data []byte) error {
	// A connection that breaks must not leave half a copy that looks whole.
	part := path.Join(s.folder, name+".part")
	f, err := s.c.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	to := path.Join(s.folder, name)
	if s.c.PosixRename(part, to) == nil {
		return nil
	}
	// A server without that does not replace a file. The old one goes only after
	// the new one is there.
	err = s.c.Rename(part, to)
	if err == nil || s.c.Rename(to, to+".old") != nil {
		return err
	}
	if err := s.c.Rename(part, to); err != nil {
		return errors.Join(err, s.c.Rename(to+".old", to))
	}
	return s.c.Remove(to + ".old")
}

func (s *sftpPlace) list(ctx context.Context) ([]string, error) {
	l, err := s.c.ReadDirContext(ctx, s.folder)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("the folder %s does not exist", s.folder)
	}
	var out []string
	for _, f := range l {
		out = append(out, f.Name())
	}
	return out, err
}

func (s *sftpPlace) remove(_ context.Context, name string) error {
	return s.c.Remove(path.Join(s.folder, name))
}

func (s *sftpPlace) close() {
	s.stop()
	s.c.Close()
	s.ssh.Close()
}

// ---- web ----

// trust accepts the certificate with the fingerprint, or else one of a known authority.
func trust(fingerprint string) *tls.Config {
	want := model.CertificateFingerprint(fingerprint)
	t := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	if want != "" {
		t.InsecureSkipVerify = true // VerifyConnection does it
		t.VerifyConnection = func(s tls.ConnectionState) error {
			if h := sha256.Sum256(s.PeerCertificates[0].Raw); hex.EncodeToString(h[:]) != want {
				return fmt.Errorf("the server has another certificate, with the fingerprint %x", h)
			}
			return nil
		}
	}
	return t
}

// client trusts servers as trust does.
func client(fingerprint string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: trust(fingerprint), DialContext: (&net.Dialer{Timeout: 20 * time.Second}).DialContext, ForceAttemptHTTP2: true},
		// Passwords and signatures are for this server only.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// roots replaces the certificate authorities of the system in tests.
var roots *x509.CertPool

// distrust says what to do about a certificate that nobody knows.
func distrust(err error) error {
	var unknown x509.UnknownAuthorityError
	var other x509.HostnameError
	var invalid x509.CertificateInvalidError
	var c *x509.Certificate
	why := "is not from a known authority"
	switch {
	case errors.As(err, &unknown):
		c = unknown.Cert
	case errors.As(err, &other):
		c, why = other.Certificate, "is for another name"
	case errors.As(err, &invalid):
		c, why = invalid.Cert, "is not valid: "+invalid.Error()
	}
	if c != nil {
		return fmt.Errorf("the certificate of the server %s. If it is your server and its SHA-256 fingerprint is %x, set that as its certificate", why, sha256.Sum256(c.Raw))
	}
	return err
}

func do(c *http.Client, r *http.Request) (int, []byte, error) {
	r.Header.Set("User-Agent", "Kuvryn-Guard")
	resp, err := c.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, distrust(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, mostAnswer))
	switch s := resp.StatusCode; {
	case err != nil:
		return s, nil, err
	case s/100 == 2:
		return s, b, nil
	case s/100 == 3:
		return s, b, fmt.Errorf("the server says that the address is %s", resp.Header.Get("Location"))
	case s == http.StatusUnauthorized:
		return s, b, errors.New("the server does not accept the user name or password")
	case s == http.StatusNotFound:
		return s, b, errors.New("the server does not know this folder")
	default:
		return s, b, fmt.Errorf("the server answered %s", resp.Status)
	}
}

type webDAV struct {
	c              *http.Client
	base           *url.URL
	user, password string
}

func newWebDAV(p api.BackupPlace) (place, error) {
	u, err := url.Parse(model.Str(p.Url))
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	u = u.JoinPath(model.Str(p.Folder))
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
		if u.RawPath != "" {
			u.RawPath += "/"
		}
	}
	return &webDAV{client(model.Str(p.Certificate)), u, model.Str(p.Username), model.Str(p.Password)}, nil
}

func (w *webDAV) request(ctx context.Context, method, name, body string, header map[string]string) (int, []byte, error) {
	r, err := http.NewRequestWithContext(ctx, method, w.base.JoinPath(name).String(), strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if w.user != "" {
		r.SetBasicAuth(w.user, w.password)
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
	return do(w.c, r)
}

func (w *webDAV) put(ctx context.Context, name string, data []byte) error {
	_, _, err := w.request(ctx, http.MethodPut, name, string(data), map[string]string{"Content-Type": "text/plain; charset=utf-8"})
	return err
}

func (w *webDAV) list(ctx context.Context) ([]string, error) {
	_, b, err := w.request(ctx, "PROPFIND", "", `<?xml version="1.0"?><propfind xmlns="DAV:"><prop><resourcetype/></prop></propfind>`, map[string]string{"Depth": "1", "Content-Type": "application/xml"})
	if err != nil {
		return nil, err
	}
	var answer struct {
		XMLName xml.Name `xml:"DAV: multistatus"`
		Files   []string `xml:"DAV: response>href"`
	}
	if err := xml.Unmarshal(b, &answer); err != nil {
		return nil, errors.New("this is not a WebDAV server")
	}
	var out []string
	for _, h := range answer.Files {
		if u, err := url.Parse(strings.TrimSpace(h)); err == nil {
			out = append(out, path.Base(u.Path))
		}
	}
	return out, nil
}

func (w *webDAV) remove(ctx context.Context, name string) error {
	_, _, err := w.request(ctx, http.MethodDelete, name, "", nil)
	return err
}

func (w *webDAV) close() { w.c.CloseIdleConnections() }

// ---- S3 ----

type s3 struct {
	c                   *http.Client
	base                *url.URL // with the bucket
	region, key, secret string
	folder              string // with a slash at the end, or empty
	now                 func() time.Time
}

func newS3(p api.BackupPlace) (place, error) {
	u, err := url.Parse(strings.TrimRight(model.Str(p.Url), "/"))
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	region := model.Str(p.Region)
	if region == "" {
		region = "us-east-1"
	}
	folder := strings.Trim(model.Str(p.Folder), "/")
	if folder != "" {
		folder += "/"
	}
	// The bucket in the path works with Amazon and with everything else.
	return &s3{client(model.Str(p.Certificate)), u.JoinPath(model.Str(p.Bucket)), region, model.Str(p.Username), model.Str(p.Password), folder, time.Now}, nil
}

// escape encodes as signatures want it, which is stricter than net/url.
func escape(s string, slash bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 || slash && c == '/' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (s *s3) request(ctx context.Context, method, object string, query [][2]string, body []byte) ([]byte, error) {
	_, b, err := s.ask(ctx, method, object, query, body, nil)
	return b, err
}

func (s *s3) ask(ctx context.Context, method, object string, query [][2]string, body []byte, header map[string]string) (int, []byte, error) {
	where := s.base.Path
	if object != "" {
		where += "/" + object
	}
	u := *s.base
	u.Path, u.RawPath = where, escape(where, true)
	var q []string
	for _, kv := range query { // sorted by name
		q = append(q, escape(kv[0], false)+"="+escape(kv[1], false))
	}
	u.RawQuery = strings.Join(q, "&")
	r, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	mac := func(k []byte, v string) []byte { h := hmac.New(sha256.New, k); h.Write([]byte(v)); return h.Sum(nil) }
	at := s.now().UTC().Format("20060102T150405Z")
	day := at[:8]
	r.Header.Set("X-Amz-Date", at)
	r.Header.Set("X-Amz-Content-Sha256", sum(body))
	const signed = "host;x-amz-content-sha256;x-amz-date"
	canonical := strings.Join([]string{method, u.RawPath, u.RawQuery, "host:" + u.Host, "x-amz-content-sha256:" + sum(body), "x-amz-date:" + at, "", signed, sum(body)}, "\n")
	scope := day + "/" + s.region + "/s3/aws4_request"
	k := mac(mac(mac(mac([]byte("AWS4"+s.secret), day), s.region), "s3"), "aws4_request")
	signature := hex.EncodeToString(mac(k, "AWS4-HMAC-SHA256\n"+at+"\n"+scope+"\n"+sum([]byte(canonical))))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.key+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
	for k, v := range header {
		r.Header.Set(k, v)
	}
	status, b, err := do(s.c, r)
	if err != nil && status != 0 {
		var why struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		}
		if xml.Unmarshal(b, &why) == nil && why.Code != "" {
			return status, nil, fmt.Errorf("the service answered %s: %s", why.Code, why.Message)
		}
	}
	return status, b, err
}

func (s *s3) put(ctx context.Context, name string, data []byte) error {
	_, err := s.request(ctx, http.MethodPut, s.folder+name, nil, data)
	return err
}

func (s *s3) list(ctx context.Context) ([]string, error) {
	var out []string
	next := ""
	for {
		q := [][2]string{{"delimiter", "/"}, {"list-type", "2"}, {"prefix", s.folder}}
		if next != "" {
			q = append([][2]string{{"continuation-token", next}}, q...)
		}
		b, err := s.request(ctx, http.MethodGet, "", q, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			XMLName xml.Name `xml:"ListBucketResult"`
			Keys    []string `xml:"Contents>Key"`
			Next    string   `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(b, &page); err != nil {
			return nil, errors.New("this is not an S3 service")
		}
		for _, k := range page.Keys {
			out = append(out, strings.TrimPrefix(k, s.folder))
		}
		if next = page.Next; next == "" {
			return out, nil
		}
	}
}

func (s *s3) remove(ctx context.Context, name string) error {
	_, err := s.request(ctx, http.MethodDelete, s.folder+name, nil, nil)
	return err
}

func (s *s3) close() { s.c.CloseIdleConnections() }
