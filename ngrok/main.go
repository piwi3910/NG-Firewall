// Command kvguard-ngrok is the ngrok agent of Kuvryn Guard. It publishes the
// services of its configuration on ngrok and tells its state on a local address.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.ngrok.com/ngrok/v2"
)

type config struct {
	Authtoken string `json:"authtoken"`
	// State is the address that tells the state.
	State     string `json:"state"`
	Endpoints []struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Upstream string `json:"upstream"`
		NoVerify bool   `json:"noVerify"` // accepts any certificate of the server
	} `json:"endpoints"`
}

// endpoint is the state of one published service.
type endpoint struct {
	Name     string `json:"name"`
	URL      string `json:"url"` // empty while it is not published
	Upstream string `json:"upstream"`
	Error    string `json:"error"`
	Rx       int64  `json:"rx"` // what closed connections received
	Tx       int64  `json:"tx"`
	wanted   string
	noVerify bool
}

type state struct {
	mu        sync.Mutex
	lost      time.Time   // when the connection ended
	Connected bool        `json:"connected"`
	Error     string      `json:"error"`
	Endpoints []*endpoint `json:"endpoints"`
}

func (s *state) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *state) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	b, _ := json.Marshal(s)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// find returns the endpoint that an event is about, for use in set.
func (s *state) find(name string) *endpoint {
	for _, e := range s.Endpoints {
		if e.Name == name {
			return e
		}
	}
	return &endpoint{}
}

// hear follows what the agent reports.
func (s *state) hear(ev ngrok.Event) {
	s.set(func() {
		switch e := ev.(type) {
		case *ngrok.EventAgentConnectSucceeded:
			s.Connected, s.Error = true, ""
			slog.Info("connected to ngrok")
		case *ngrok.EventAgentDisconnected:
			what := "cannot connect to ngrok"
			if s.Connected {
				s.lost = time.Now()
				what = "the connection to ngrok ended"
			}
			s.Connected = false
			if e.Error != nil {
				s.Error = brief(e.Error)
				slog.Warn(what, "error", s.Error)
			}
		case *ngrok.EventConnectionClosed:
			x := s.find(e.Endpoint.Name())
			x.Rx, x.Tx = x.Rx+e.BytesIn, x.Tx+e.BytesOut
		case *ngrok.EventUpstreamDialComplete:
			x := s.find(e.Endpoint.Name())
			x.Error = ""
			if e.Err != nil {
				x.Error = "the server does not answer: " + brief(e.Err)
			}
		}
	})
}

// brief makes one short line of an error. Those of ngrok explain at length.
func brief(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}

// pause waits longer after each failure. It reports false when the program ends.
func pause(ctx context.Context, failures int) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(min(5*time.Second<<min(failures, 4), time.Minute)):
		return true
	}
}

func (s *state) publish(ctx context.Context, agent ngrok.Agent, e *endpoint) {
	for failures := 0; ; failures++ {
		options := []ngrok.EndpointOption{ngrok.WithName(e.Name)}
		if e.wanted != "" {
			options = append(options, ngrok.WithURL(e.wanted))
		}
		f, err := agent.Forward(ctx, ngrok.WithUpstream(e.Upstream, ngrok.WithUpstreamTLSClientConfig(&tls.Config{InsecureSkipVerify: e.noVerify})), options...)
		if err != nil {
			s.set(func() { e.Error = brief(err) })
			slog.Warn("cannot publish", "endpoint", e.Name, "error", brief(err))
		} else {
			failures = 0
			s.set(func() { e.URL, e.Error = f.URL().String(), "" })
			slog.Info("published", "endpoint", e.Name, "address", f.URL().String(), "server", e.Upstream)
			select {
			case <-ctx.Done():
				return
			case <-f.Done():
			}
			s.set(func() { e.URL = "" })
		}
		if !pause(ctx, failures) {
			return
		}
	}
}

func run(file, server, ca string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var c config
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s := &state{Endpoints: []*endpoint{}}
	for _, e := range c.Endpoints {
		s.Endpoints = append(s.Endpoints, &endpoint{Name: e.Name, Upstream: e.Upstream, wanted: e.URL, noVerify: e.NoVerify})
	}
	l, err := net.Listen("tcp", c.State)
	if err != nil {
		return err
	}
	go func() {
		_ = (&http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second}).Serve(l)
	}()
	options := []ngrok.AgentOption{ngrok.WithAuthtoken(c.Authtoken), ngrok.WithClientInfo("kuvryn-guard", "1"),
		ngrok.WithAutoConnect(false), ngrok.WithEventHandler(s.hear),
		// Without an end of its own, one that the policies drop says nothing for minutes.
		ngrok.WithDialer(&net.Dialer{Timeout: 15 * time.Second})}
	if server != "" {
		options = append(options, ngrok.WithAgentConnectURL(server))
	}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("no certificate in " + ca)
		}
		options = append(options, ngrok.WithAgentConnectCAs(pool))
	}
	agent, err := ngrok.NewAgent(options...)
	if err != nil {
		return err
	}
	// After this the library connects again itself, unless ngrok refuses it.
	for failures := 0; ; failures++ {
		if err = agent.Connect(ctx); err == nil {
			break
		}
		s.set(func() { s.Error = brief(err) })
		slog.Warn("cannot connect to ngrok", "error", brief(err))
		if !pause(ctx, failures) {
			return nil
		}
	}
	var all sync.WaitGroup
	for _, e := range s.Endpoints {
		all.Go(func() { s.publish(ctx, agent, e) })
	}
	gone := false
	for tick := time.Tick(10 * time.Second); ctx.Err() == nil && !gone; {
		select {
		case <-ctx.Done():
		case <-tick:
			s.set(func() { gone = !s.Connected && time.Since(s.lost) > 3*time.Minute })
		}
	}
	if gone { // the service starts it again
		return errors.New("the connection to ngrok does not come back")
	}
	_ = agent.Disconnect()
	all.Wait()
	return nil
}

func main() {
	file := flag.String("config", "", "configuration file")
	server := flag.String("server", "", "another server than that of ngrok, for tests")
	ca := flag.String("ca", "", "file with the authority of that server")
	flag.Parse()
	if err := run(*file, *server, *ca); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
