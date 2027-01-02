package ups

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// nut is a server with one UPS that wants a password.
type nut struct {
	mu   sync.Mutex
	vars map[string]string
}

func (n *nut) set(vars map[string]string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.vars = vars
}

func (n *nut) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			user := false
			for s := bufio.NewScanner(c); s.Scan(); {
				n.mu.Lock()
				vars := n.vars
				n.mu.Unlock()
				switch line := s.Text(); {
				case vars == nil:
					return
				case line == `USERNAME "fw"`:
					user = true
					fmt.Fprintln(c, "OK")
				case line == `PASSWORD "a \"b\""`, line == `LOGIN "big"` && user:
					fmt.Fprintln(c, "OK")
				case line == `LIST VAR "big"`:
					fmt.Fprintln(c, "BEGIN LIST VAR big")
					for k, v := range vars {
						fmt.Fprintf(c, "VAR big %s \"%s\"\n", k, v)
					}
					fmt.Fprintln(c, "END LIST VAR big")
				default:
					fmt.Fprintln(c, "ERR ACCESS-DENIED")
				}
			}
		}()
	}
}

func TestPowerCut(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	n := &nut{}
	n.set(map[string]string{"ups.status": "OL", "battery.charge": "100"})
	go n.serve(l)

	var mu sync.Mutex
	var kinds []string
	off := 0
	m := New(false)
	m.every, m.lost, m.grace = 5*time.Millisecond, 50*time.Millisecond, 20*time.Millisecond
	m.publish = func(kind, _, _ string) { mu.Lock(); kinds = append(kinds, kind); mu.Unlock() }
	m.powerOff = func(context.Context, api.Ups) error { mu.Lock(); off++; mu.Unlock(); return nil }
	wait := func(what string, f func() bool) {
		t.Helper()
		for range 400 {
			mu.Lock()
			ok := f()
			mu.Unlock()
			if ok {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("no %s, only %v", what, kinds)
	}
	said := func(k string) func() bool { return func() bool { return slices.Contains(kinds, k) } }

	u := api.Ups{Connection: model.Ptr(api.UpsConnectionNetwork), Server: model.Ptr(l.Addr().String()), Name: model.Ptr("big"), Username: model.Ptr("fw"), Password: model.Ptr(`a "b"`)}
	m.Follow(t.Context(), model.Config{Ups: &u})
	wait("answer", func() bool { return m.Status().Answers })
	if m.Power() != nil {
		t.Error("the power is not out")
	}
	n.set(map[string]string{"ups.status": "OB", "battery.charge": "50", "battery.runtime": "900"})
	wait("power cut", said("power-down"))
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	if off > 0 || m.Power() == nil {
		t.Error("shut down too early, or the monitor does not know")
	}
	mu.Unlock()
	// The power comes back in the last seconds.
	n.set(map[string]string{"ups.status": "OB LB"})
	wait("warning", said("power-shutdown"))
	n.set(map[string]string{"ups.status": "OL CHRG LB"})
	wait("power", said("power-up"))
	time.Sleep(40 * time.Millisecond)
	mu.Lock()
	if off > 0 {
		t.Error("shut down although the power is back")
	}
	mu.Unlock()
	// Without an answer during a power cut, nobody knows how long it lasts.
	n.set(map[string]string{"ups.status": "OB", "battery.charge": "50"})
	wait("second cut", func() bool { return m.Power() != nil })
	n.set(nil)
	wait("shutdown", func() bool { return off == 1 && slices.Contains(kinds, "power-ups-down") })
	m.Follow(t.Context(), model.Config{})
	if s := m.Status(); s.Configured || s.Answers {
		t.Errorf("%+v", s)
	}
}

func TestMustEnd(t *testing.T) {
	for want, vars := range map[string]map[string]string{
		"":             {"ups.status": "OB", "battery.charge": "21", "battery.runtime": "301"},
		"only 20%":     {"ups.status": "OB", "battery.charge": "20"},
		"only 5 more":  {"ups.status": "OB", "battery.charge": "80", "battery.runtime": "300"},
		"nearly empty": {"ups.status": "OB LB"},
		"announced":    {"ups.status": "OL FSD"},
	} {
		got := mustEnd(api.Ups{}, read(vars))
		if !strings.Contains(got, want) || want == "" && got != "" {
			t.Errorf("%v: %q", vars, got)
		}
	}
	never := api.Ups{ShutdownPercent: model.Ptr(0), ShutdownMinutes: model.Ptr(0)}
	if got := mustEnd(never, read(map[string]string{"ups.status": "OB", "battery.charge": "0", "battery.runtime": "0"})); got != "" {
		t.Error(got)
	}
	if got := mustEnd(api.Ups{}, read(map[string]string{"ups.status": "OL", "battery.charge": "3"})); got != "" {
		t.Error("an empty battery with power:", got)
	}
}

// The machine with the UPS goes off right after it told everybody to end.
func TestSilenceDoesNotStopTheEnd(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	n := &nut{}
	n.set(map[string]string{"ups.status": "OB FSD"})
	go n.serve(l)
	m := New(false)
	m.every, m.lost, m.grace = 5*time.Millisecond, time.Hour, 100*time.Millisecond
	m.publish = func(kind, _, _ string) {
		if kind == "power-shutdown" {
			n.set(nil)
		}
	}
	off := make(chan bool, 1)
	m.powerOff = func(context.Context, api.Ups) error { off <- true; return nil }
	m.Follow(t.Context(), model.Config{Ups: &api.Ups{Connection: model.Ptr(api.UpsConnectionNetwork), Server: model.Ptr(l.Addr().String()), Name: model.Ptr("big"), Username: model.Ptr("fw"), Password: model.Ptr(`a "b"`)}})
	select {
	case <-off:
	case <-time.After(5 * time.Second):
		t.Error("it does not shut down")
	}
}
