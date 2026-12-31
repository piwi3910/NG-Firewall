package alert

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func TestFailedMessagesAreSentLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := New()
		online := false
		var got []string
		m.send = func(_ context.Context, a api.AlertTarget, e api.AlertEvent) error {
			if !online {
				return errors.New("no route")
			}
			got = append(got, a.Name+" "+e.Message)
			return nil
		}
		links := []api.AlertTargetEvents{api.AlertTargetEventsLink}
		m.Follow(t.Context(), model.Config{Alerts: &[]api.AlertTarget{{Name: "all"}, {Name: "links", Events: &links}, {Name: "off", Disabled: model.Ptr(true)}}})
		ctx, stop := context.WithCancel(t.Context())
		go m.Run(ctx)
		m.Receive(events.Event{Time: time.Now(), Kind: "link-down", Name: "dsl", Text: "dsl is down"})
		m.Receive(events.Event{Time: time.Now(), Kind: "commit", Name: "2", Text: "version 2"})
		time.Sleep(10 * time.Minute)
		if e := m.Recent()[1]; len(got) != 0 || !strings.Contains(model.Str(e.Error), "no route") {
			t.Fatalf("%v %+v", got, e)
		}
		online = true
		time.Sleep(20 * time.Minute)
		if len(got) != 3 || strings.Contains(strings.Join(got, ","), "links version") || m.Recent()[1].Error != nil {
			t.Errorf("sent %v", got)
		}
		stop()
		synctest.Wait()
	})
}

func TestWatcherReportsLastingChanges(t *testing.T) {
	m := New()
	w := NewWatcher()
	w.publish = func(kind, name, text string) { m.Receive(events.Event{Kind: kind, Name: name, Text: text}) }
	up, runs := true, true
	w.up = func(n string) bool { return n == "eth0" && up }
	w.active = func(context.Context, string) bool { return runs }
	w.used = func(string) int { return 50 }
	s := State{Config: model.Config{Interfaces: []api.Interface{{Name: "eth0"}, {Name: "unused"}}}, Units: []string{"x.service"}, Disks: []string{"/"}, Version: api.Version{Version: 1}}
	looks := func(n int) string {
		before := len(m.Recent())
		for range n {
			w.Look(context.Background(), s)
		}
		var out []string
		for _, e := range m.Recent()[:len(m.Recent())-before] {
			out = append(out, e.Message)
		}
		return strings.Join(out, "; ")
	}
	if s := looks(5); s != "" {
		t.Errorf("at the start: %s", s)
	}
	up = false
	if s := looks(2); s != "" {
		t.Errorf("too early: %s", s)
	}
	if s := looks(5); s != "Interface eth0 is down" {
		t.Errorf("down: %s", s)
	}
	up, runs = true, false
	if s := looks(5); s != "Service x does not run; Interface eth0 is up again" {
		t.Errorf("up: %s", s)
	}
	s.Version = api.Version{Version: 2, User: "admin"}
	s.Fault = "nft: no"
	if s := looks(1); !strings.Contains(s, "version 2") || !strings.Contains(s, "nft: no") {
		t.Errorf("commit: %s", s)
	}
}

func TestOneMessageForEachDisk(t *testing.T) {
	w := NewWatcher()
	var got []string
	w.publish = func(kind, name, _ string) { got = append(got, kind+" "+name) }
	w.used = func(string) int { return 99 }
	w.disk = func(d string) (uint64, bool) { return map[string]uint64{"/": 1, "/config": 1, "/var/log": 2}[d], true }
	for range 5 {
		w.Look(context.Background(), State{Disks: []string{"/", "/config", "/var/log"}})
	}
	if s := strings.Join(got, ", "); s != "storage-down /, storage-down /var/log" {
		t.Error(s)
	}
}

// Every kind of event has to be in the list to choose from, and the end of a
// problem has to show as such.
func TestKinds(t *testing.T) {
	for kind, want := range map[string]bool{"module-fault": false, "container-running": true, "cluster-member-back": true, "cluster-member-away": false,
		"firewall-online": true, "sdwan-line-up": true, "signatures-over": true, "attack": false, "quarantine": false, "quarantine-over": true, "certificate-failed": false, "assistant": false, "ssh-host-key": false, "shared-configuration-refused": false} {
		m := New()
		m.Receive(events.Event{Kind: kind})
		if got := model.Bool(m.Recent()[0].Resolved); got != want {
			t.Errorf("%s: resolved %v", kind, got)
		}
		found := false
		for i := len(kind); i > 0; i = strings.LastIndex(kind[:i], "-") {
			found = found || api.AlertTargetEvents(kind[:i]).Valid()
		}
		if !found {
			t.Errorf("nobody can choose %s", kind)
		}
	}
}

func TestWebhook(t *testing.T) {
	var body map[string]any
	code := 200
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(code)
	}))
	defer s.Close()
	a := api.AlertTarget{Name: "x", Type: api.AlertTargetTypeWebhook, Url: model.Ptr(s.URL + "/secret")}
	if err := Send(context.Background(), a, api.AlertEvent{Event: "link", Message: "dsl is down"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(body["text"].(string), "dsl is down") || body["event"] != "link" {
		t.Errorf("%v", body)
	}
	code = 500
	if err := Send(context.Background(), a, api.AlertEvent{}); err == nil {
		t.Error("an error counts as sent")
	}
	s.Close()
	if err := Send(context.Background(), a, api.AlertEvent{}); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("the error shows the address: %v", err)
	}
}

// mailServer speaks just enough SMTP to receive one message.
func mailServer(t *testing.T, offerTLS bool, cert tls.Certificate) (string, <-chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	out := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { c.Close() }()
		r := bufio.NewReader(c)
		say := func(s string) { fmt.Fprint(c, s+"\r\n") }
		say("220 hi")
		var all strings.Builder
		data := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				out <- all.String()
				return
			}
			line = strings.TrimRight(line, "\r\n")
			all.WriteString(line + "\n")
			switch {
			case data:
				if line == "." {
					data = false
					say("250 ok")
				}
			case strings.HasPrefix(line, "EHLO"):
				if _, enc := c.(*tls.Conn); !enc && offerTLS {
					say("250-me\r\n250 STARTTLS")
				} else {
					say("250-me\r\n250 AUTH PLAIN LOGIN")
				}
			case line == "STARTTLS":
				say("220 go")
				c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				r = bufio.NewReader(c)
			case strings.HasPrefix(line, "AUTH"):
				say("235 ok")
			case line == "DATA":
				data = true
				say("354 go")
			case line == "QUIT":
				say("221 bye")
				out <- all.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	return l.Addr().String(), out
}

func TestMail(t *testing.T) {
	h := httptest.NewTLSServer(nil)
	defer h.Close()
	roots = h.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	defer func() { roots = nil }()
	addr, got := mailServer(t, true, h.TLS.Certificates[0])
	a := api.AlertTarget{Name: "x", Type: api.AlertTargetTypeEmail, Server: &addr, Sender: model.Ptr("fw@example.com"), Recipients: &[]string{"me@example.com"}, Username: model.Ptr("u"), Password: model.Ptr("p")}
	if err := Send(context.Background(), a, api.AlertEvent{Event: "link", Message: "Zürich is down"}); err != nil {
		t.Fatal(err)
	}
	s := <-got
	for _, want := range []string{"AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00u\x00p")), "RCPT TO:<me@example.com>", "Subject: =?utf-8?q?", "Z=C3=BCrich is down"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q is missing in\n%s", want, s)
		}
	}
	// Without encryption, nothing is sent and the password stays here.
	addr, got = mailServer(t, false, tls.Certificate{})
	if err := Send(context.Background(), a, api.AlertEvent{}); err == nil {
		t.Error("sent without encryption")
	}
	if s := <-got; strings.Contains(s, "AUTH") || strings.Contains(s, "MAIL") {
		t.Errorf("sent without encryption: %s", s)
	}
}
