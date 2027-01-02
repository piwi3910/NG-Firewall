package alert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// post calls a webhook. Slack, Mattermost and Teams read "text", Discord reads
// "content", and other programs can use the separate fields.
func post(ctx context.Context, to string, e api.AlertEvent) error {
	host, _ := os.Hostname()
	b, err := json.Marshal(map[string]any{
		"text": subject(e), "content": subject(e), "firewall": host, "event": e.Event,
		"message": e.Message, "time": e.Time.UTC().Format(time.RFC3339), "resolved": model.Bool(e.Resolved),
		"name": model.Str(e.Name), "rule": model.Str(e.Rule), "importance": urgencyOf(e).String(),
	})
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(b))
	if err != nil {
		return errors.New("the address of the webhook is not valid")
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which can hold a key
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the webhook answered %s", resp.Status)
	}
	return nil
}

// login is the older way to sign in that some mail servers only offer.
type login struct{ user, password string }

func (l login) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("the connection is not encrypted")
	}
	return "LOGIN", nil, nil
}

func (l login) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(string(from)), "user") {
		return []byte(l.user), nil
	}
	return []byte(l.password), nil
}

func mailTo(ctx context.Context, a api.AlertTarget, subject, text string) error {
	security := api.AlertTargetSecurityStarttls
	if a.Security != nil {
		security = *a.Security
	}
	host, port := model.MailServer(a)
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	defer conn.Close()
	if t, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(t)
	}
	conf := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	if security == api.AlertTargetSecurityTls {
		conn = tls.Client(conn, conf)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	name, _ := os.Hostname()
	if name == "" {
		name = "localhost"
	}
	if err := c.Hello(name); err != nil {
		return err
	}
	if security == api.AlertTargetSecurityStarttls {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the mail server does not offer STARTTLS")
		}
		if err := c.StartTLS(conf); err != nil {
			return err
		}
	}
	if user := model.Str(a.Username); user != "" {
		var auth smtp.Auth = smtp.PlainAuth("", user, model.Str(a.Password), host)
		if ok, ways := c.Extension("AUTH"); !ok {
			return errors.New("the mail server does not accept a user name")
		} else if !strings.Contains(" "+ways+" ", " PLAIN ") {
			auth = login{user, model.Str(a.Password)}
		}
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("signing in to the mail server: %w", err)
		}
	}
	from := model.Str(a.Sender)
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, r := range model.List(a.Recipients) {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("%s: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	m, err := compose(a, subject, text)
	if err != nil {
		return err
	}
	if _, err := w.Write(m); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = c.Quit() // the message is accepted already
	return nil
}

// compose writes a mail with its headers.
func compose(a api.AlertTarget, subject, text string) ([]byte, error) {
	from := model.Str(a.Sender)
	_, domain, _ := strings.Cut(from, "@")
	var m bytes.Buffer
	for _, h := range [][2]string{
		{"From", "Kuvryn Guard <" + from + ">"}, {"To", strings.Join(model.List(a.Recipients), ", ")},
		{"Subject", mime.QEncoding.Encode("utf-8", oneLine(subject))},
		{"Date", time.Now().Format(time.RFC1123Z)}, {"Message-ID", "<" + rand.Text() + "@" + domain + ">"},
		{"MIME-Version", "1.0"}, {"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"}, {"Auto-Submitted", "auto-generated"},
	} {
		fmt.Fprintf(&m, "%s: %s\r\n", h[0], h[1])
	}
	m.WriteString("\r\n")
	q := quotedprintable.NewWriter(&m)
	if _, err := io.WriteString(q, text); err != nil {
		return nil, err
	}
	err := q.Close()
	return m.Bytes(), err
}
