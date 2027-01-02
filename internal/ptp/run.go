package ptp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/refclock"
)

const (
	// quick is how soon the end of ptp4l means that it can't work this way.
	quick = 20 * time.Second
	// tries is how often that may happen before the kernel stamps instead.
	tries = 3
	// fresh is how long an answer of a server counts.
	fresh = 5 * time.Second
)

// service runs all ports.
type service struct {
	dir   string
	ports []Port
	look  func(string) (Stamps, error)

	mu     sync.Mutex
	broken map[string]bool // ports whose stamps in hardware did not work
	status []api.PtpPort
}

// Run does what the file says until ctx ends.
func Run(ctx context.Context, file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	s := &service{dir: RunDir, look: Look, broken: map[string]bool{}}
	if err := json.Unmarshal(b, &s.ports); err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	s.run(ctx)
	return nil
}

// run starts everything again when a port comes, goes or must be done another way,
// because that can change what its neighbors may do.
func (s *service) run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var now []job
	var wait sync.WaitGroup
	stop := func() {}
	defer func() { stop(); wait.Wait(); _ = os.Remove(StatusFile) }()
	for {
		s.mu.Lock()
		next := decide(s.ports, s.look, s.broken)
		s.mu.Unlock()
		if !reflect.DeepEqual(next, now) {
			stop()
			wait.Wait()
			now = next
			s.mu.Lock()
			s.status = make([]api.PtpPort, len(now))
			for n, j := range now {
				s.status[n] = j.first()
			}
			s.mu.Unlock()
			inner, end := context.WithCancel(ctx)
			stop = end
			for n, j := range now {
				if j.fault == "" {
					wait.Go(func() { s.keep(inner, n, j) })
				}
			}
		}
		s.mu.Lock()
		b, _ := json.Marshal(s.status)
		s.mu.Unlock()
		_ = replace(StatusFile, b)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (j job) first() api.PtpPort {
	p := api.PtpPort{Interface: j.Interface, Role: api.PtpPortRoleServer, Stamps: api.PtpPortStampsSoftware, State: api.PtpPortStateWaiting}
	if j.client() {
		p.Role, p.Source = api.PtpPortRoleClient, &j.Name
	}
	if j.hardware {
		clock := fmt.Sprintf("/dev/ptp%d", j.clock)
		p.Stamps, p.Clock = api.PtpPortStampsHardware, &clock
	}
	if j.note != "" {
		p.Note = &j.note
	}
	if j.fault != "" {
		p.State, p.Error = api.PtpPortStateFault, &j.fault
	}
	return p
}

func (s *service) set(n int, f func(p *api.PtpPort)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.status[n])
}

// keep runs one port until ctx ends.
func (s *service) keep(ctx context.Context, n int, j job) {
	for bad := 0; ctx.Err() == nil; {
		began := time.Now()
		err := s.serve(ctx, n, j)
		if ctx.Err() != nil {
			return
		}
		fmt.Printf("%s: %v\n", j.Interface, err)
		s.set(n, func(p *api.PtpPort) {
			why := err.Error()
			p.State, p.Error = api.PtpPortStateFault, &why
		})
		if time.Since(began) > quick {
			bad = 0
		} else if bad++; bad >= tries && j.hardware {
			s.mu.Lock()
			s.broken[j.Interface] = true
			s.mu.Unlock()
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

// serve runs the programs of a port until one ends.
func (s *service) serve(ctx context.Context, n int, j job) error {
	ctx, stop := context.WithCancel(ctx)
	path := func(what string) string { return fmt.Sprintf("%s/%d.%s", s.dir, n, what) }
	ended := make(chan error, 2)
	var wait sync.WaitGroup
	defer wait.Wait()
	defer stop()
	start := func(name string, args ...string) {
		wait.Go(func() { ended <- program(ctx, j.Interface, name, args...) })
	}

	w := &watch{s: s, n: n, job: j, tai: taiOffset()}
	if j.client() && !j.hardware {
		// ptp4l looks for this socket only once, and chrony makes a new one with each
		// start. So it talks to us.
		_ = os.Remove(path("sample"))
		in, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path("sample"), Net: "unixgram"})
		if err != nil {
			return err
		}
		wait.Go(func() { w.relay(in) })
		wait.Go(func() { <-ctx.Done(); in.Close() })
	}
	if j.client() && j.hardware {
		d, err := os.Open(fmt.Sprintf("/dev/ptp%d", j.clock))
		if err != nil {
			return err
		}
		defer d.Close()
		w.card = d
	}
	ask, err := newAsker(path("ask"), path("ptp4l"), j.Domain)
	if err != nil {
		return err
	}
	defer ask.close()
	w.ask = ask
	if err := os.WriteFile(path("conf"), []byte(j.settings(s.dir, n)), 0o600); err != nil {
		return err
	}
	if j.steer {
		// A step of the clock of the firewall must not take hours in the card.
		start("phc2sys", "-s", "CLOCK_REALTIME", "-c", fmt.Sprintf("/dev/ptp%d", j.clock), "-O", fmt.Sprint(w.tai), "-S", "0.0001", "-R", "4", "-q", "-m", "-l", "5")
	}
	start("ptp4l", "-f", path("conf"))

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-ended:
			return err
		case <-tick.C:
		}
		if err := w.look(); err != nil {
			return err
		}
	}
}

// program runs a program until ctx ends, and returns the last it said.
func program(ctx context.Context, port, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	// It may not stay behind when this service is killed.
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
	c.WaitDelay = 3 * time.Second
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	c.Stdout, c.Stderr = w, w
	err = c.Start()
	w.Close()
	if err != nil {
		return err
	}
	last := ""
	for l := bufio.NewScanner(r); l.Scan(); {
		_, text, ok := strings.Cut(l.Text(), "]: ")
		if !ok {
			text = l.Text()
		}
		fmt.Printf("%s %s: %s\n", port, name, text)
		// The first mistake says more than what follows from it.
		if last == "" || !strings.HasPrefix(text, "failed to") {
			last = text
		}
	}
	err = c.Wait()
	if last == "" {
		return fmt.Errorf("%s ended: %v", filepath.Base(name), err)
	}
	return errors.New(name + ": " + last)
}

// watch follows one running port.
type watch struct {
	s *service
	n int
	job
	ask  *asker
	card *os.File // the clock of the card, for a client
	tai  int
	said serving

	mu   sync.Mutex
	last time.Time // when a server was heard
	mute int       // how often ptp4l did not answer
}

func (w *watch) relay(in *net.UnixConn) {
	b := make([]byte, 64)
	for {
		n, err := in.Read(b)
		if err != nil {
			return
		}
		w.heard()
		refclock.Pass(w.Socket, b[:n])
	}
}

func (w *watch) heard() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = time.Now()
}

func (w *watch) look() error {
	v, err := w.ask.view()
	if err != nil {
		if w.mute++; w.mute == 15 {
			return errors.New("ptp4l does not answer")
		}
		return nil
	}
	w.mute = 0
	if w.client() {
		err = w.follow(v)
	} else {
		err = w.give(v)
	}
	return err
}

// follow passes on what the card knows, and tells how it goes.
func (w *watch) follow(v view) error {
	if w.hardware && v.port == portSlave {
		at, ahead, err := refclock.Compare(w.card)
		if err != nil {
			return errors.New("the clock of the network card does not answer")
		}
		if v.flags&flagTAI != 0 {
			off := w.tai
			if v.flags&flagOffsetValid != 0 {
				off = v.utcOffset
			}
			ahead -= time.Duration(off) * time.Second
		}
		w.heard()
		refclock.Send(w.Socket, at, ahead)
	}
	w.mu.Lock()
	follows := time.Since(w.last) < fresh
	w.mu.Unlock()
	w.s.set(w.n, func(p *api.PtpPort) {
		p.State, p.Error = api.PtpPortStateWaiting, nil
		p.Server, p.ServerClass, p.Steps, p.OffsetSeconds, p.DelaySeconds = nil, nil, nil, nil, nil
		switch {
		case v.port == portFaulty:
			why := "the port is down, or sending failed"
			p.State, p.Error = api.PtpPortStateFault, &why
		case v.port == portSlave || v.port == portUncalibrated:
			offset, delay := v.offset.Seconds(), v.delay.Seconds()
			p.Server, p.ServerClass, p.Steps = &v.server, &v.class, &v.steps
			if follows {
				p.State, p.OffsetSeconds, p.DelaySeconds = api.PtpPortStateFollowing, &offset, &delay
			}
		}
	})
	return nil
}

// give tells the clients how good the time is.
func (w *watch) give(v view) error {
	if taiOffset() != w.tai {
		return errors.New("there was a leap second") // phc2sys has to know
	}
	if q := quality(told(), w.tai, w.hardware); q != w.said {
		if err := w.ask.serve(q); err != nil {
			return err
		}
		w.said = q
	}
	w.s.set(w.n, func(p *api.PtpPort) {
		class, asked := int(w.said.class), int64(v.asked)
		p.State, p.Error, p.ServerClass, p.Requests = api.PtpPortStateWaiting, nil, &class, &asked
		switch v.port {
		case portMaster:
			p.State, p.Server = api.PtpPortStateServing, &v.server
		case portFaulty:
			why := "the port is down, or sending failed"
			p.State, p.Error = api.PtpPortStateFault, &why
		}
	})
	return nil
}

// Status returns what the service wrote last, or nothing when it does not run.
func Status() []api.PtpPort {
	out := []api.PtpPort{}
	i, err := os.Stat(StatusFile)
	if err != nil || time.Since(i.ModTime()).Abs() > 10*time.Second {
		return out
	}
	if b, err := os.ReadFile(StatusFile); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}
