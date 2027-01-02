package diag

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/system"
)

// ErrBusy is returned when too many recordings run.
var ErrBusy = errors.New("four recordings are running already. Wait until one ends")

// Capture describes a recording of packets.
type Capture struct {
	Interface string
	Text      bool
	Network   netip.Prefix // zero for all
	Port      int
	Protocol  string
	Seconds   int
	Packets   int
	// Web is the port of the web interface.
	Web int
	// Client and Local are the two ends of the connection that carries the
	// recording. It must not record itself.
	Client, Local netip.Addr
	// FastPath are the ports to take off the fast path meanwhile.
	FastPath []string
	// Allowed returns the ports that may be on the fast path now.
	Allowed func() []string
}

func (c Capture) args() []string {
	a := []string{"-i", c.Interface, "-n", "-p", "--immediate-mode", "-c", fmt.Sprint(c.Packets)}
	if c.Text {
		a = append(a, "-l")
	} else {
		a = append(a, "-U", "-w", "-")
	}
	var f []string
	if c.Network.IsValid() {
		if c.Network.IsSingleIP() {
			f = append(f, "host "+c.Network.Addr().String())
		} else {
			f = append(f, "net "+c.Network.Masked().String())
		}
	}
	if c.Port > 0 {
		f = append(f, fmt.Sprintf("port %d", c.Port))
	}
	switch c.Protocol {
	case "tcp", "udp", "arp":
		f = append(f, c.Protocol)
	case "icmp":
		f = append(f, "(icmp or icmp6)")
	}
	if c.Client.IsValid() && c.Local.IsValid() {
		f = append(f, fmt.Sprintf("not (tcp port %d and host %s and host %s)", c.Web, c.Client, c.Local))
	}
	if len(f) > 0 {
		a = append(a, strings.Join(f, " and "))
	}
	return a
}

// Recorder runs recordings and stops the fast path where it would hide
// packets.
type Recorder struct {
	mu     sync.Mutex
	active int
	paused []string                                         // one entry per recording and port
	nft    func(ctx context.Context, commands string) error // replaces system.Nft in tests
}

// Record writes packets to w until the recording ends. begin is called when
// it works, before the first byte.
func (r *Recorder) Record(ctx context.Context, c Capture, w io.Writer, begin func()) error {
	r.mu.Lock()
	if r.active >= 4 {
		r.mu.Unlock()
		return ErrBusy
	}
	r.active++
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.active--
		r.mu.Unlock()
	}()
	if err := r.pause(ctx, c.FastPath); err != nil {
		return err
	}
	defer r.resume(c.FastPath, c.Allowed)

	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.Seconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "tcpdump", c.args()...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGINT) }
	cmd.WaitDelay = 3 * time.Second
	started := &starter{w: w, begin: begin}
	var errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = started, &errOut
	err := cmd.Run()
	if ctx.Err() != nil || err == nil {
		started.once.Do(begin) // no packets is an answer too
		return nil
	}
	return fmt.Errorf("tcpdump: %s", strings.TrimSpace(errOut.String()))
}

// starter calls begin before the first byte.
type starter struct {
	w     io.Writer
	once  sync.Once
	begin func()
}

func (s *starter) Write(b []byte) (int, error) {
	s.once.Do(s.begin)
	return s.w.Write(b)
}

// Without does something while no connection is on the fast path. Afterwards the
// rules look at every connection again before it may go back there.
func (r *Recorder) Without(ctx context.Context, ports []string, allowed func() []string, do func() error) error {
	if err := r.pause(ctx, ports); err != nil {
		return err
	}
	defer r.resume(ports, allowed)
	return do()
}

func (r *Recorder) pause(ctx context.Context, ports []string) error {
	if len(ports) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var fresh []string
	for _, p := range ports {
		if !slices.Contains(r.paused, p) {
			fresh = append(fresh, p)
		}
	}
	if len(fresh) > 0 {
		if err := r.run(ctx, render.FastPathOff(fresh)); err != nil {
			return fmt.Errorf("turning the fast path off: %w", err)
		}
	}
	r.paused = append(r.paused, ports...)
	return nil
}

func (r *Recorder) run(ctx context.Context, commands string) error {
	if r.nft != nil {
		return r.nft(ctx, commands)
	}
	return system.Nft(ctx, commands)
}

func (r *Recorder) resume(ports []string, allowed func() []string) {
	if len(ports) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var free []string
	for _, p := range ports {
		if i := slices.Index(r.paused, p); i >= 0 {
			r.paused = slices.Delete(r.paused, i, i+1)
		}
		if !slices.Contains(r.paused, p) {
			free = append(free, p)
		}
	}
	// One port at a time: a commit meanwhile may have put some back.
	// It may also have shaped one, which must then stay off. Reading the
	// configuration waits for a commit in progress, so the second look sees a
	// commit that came in between.
	ctx := context.Background()
	if ports := allowed(); len(r.paused) == 0 && len(ports) > 0 {
		if err := r.run(ctx, render.FastPathFresh()); err == nil {
			free = ports // it took off those that a commit put back
			defer func() { _ = r.run(ctx, render.FastPathOpen()) }()
		}
	}
	for _, p := range free {
		if !slices.Contains(allowed(), p) {
			continue
		}
		_ = r.run(ctx, render.FastPathOn([]string{p}))
		if !slices.Contains(allowed(), p) {
			_ = r.run(ctx, render.FastPathOff([]string{p}))
		}
	}
}
