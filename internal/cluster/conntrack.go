package cluster

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// tracker runs conntrackd, which tells the other member about connections, so
// that they go on after a failover.
type tracker struct {
	dir     string
	config  string
	cmd     *exec.Cmd
	done    chan struct{}
	started time.Time
	// apart is since when this member may lack connections of the other one, and
	// asked when the running conntrackd got them, in Unix nanoseconds or zero.
	apart time.Time
	asked *atomic.Int64
}

// knows reports whether the connections of the other member should be here. When
// they cannot be shared, that does not hold up work for long.
func (t *tracker) knows() bool {
	if t.cmd != nil {
		if n := t.asked.Load(); n != 0 && time.Since(time.Unix(0, n)) > time.Second {
			return true
		}
	}
	return time.Since(t.apart) > 30*time.Second
}

func (t *tracker) file() string { return filepath.Join(t.dir, "conntrackd.conf") }

// linkName is a second name for the cable. conntrackd takes names such as a0
// for the start of an IPv6 address.
const linkName = "kvguard-link"

func trackerConfig(dir string, self int) string {
	return fmt.Sprintf(`# Written by the failover service. Changes made here are lost.
Sync {
	Mode FTFW {
		DisableExternalCache Off
		PurgeTimeout 60
	}
	UDP {
		IPv4_address %s
		IPv4_Destination_Address %s
		Port %d
		Interface %s
		SndSocketBuffer 4194304
		RcvSocketBuffer 4194304
		Checksum on
	}
	Options {
		TCPWindowTracking Off
	}
}
General {
	HashSize 65536
	HashLimit 524288
	Syslog off
	LogFile off
	LockFile %[5]s/conntrackd.lock
	UNIX {
		Path %[5]s/conntrackd.ctl
	}
	NetlinkBufferSize 4194304
	NetlinkBufferSizeMaxGrowth 33554432
	Filter From Userspace {
		Protocol Accept {
			TCP
			UDP
			ICMP
			IPv6-ICMP
			SCTP
		}
		Address Ignore {
			IPv4_address 127.0.0.0/8
			IPv4_address %s
			IPv6_address ::1
			IPv6_address %s
			IPv6_address fe80::/10
			IPv6_address ff00::/8
		}
	}
}
`, link4(self), link4(1-self), model.ClusterStatePort, linkName, dir, model.ClusterNet4, model.ClusterNet6)
}

// run starts conntrackd, or starts it again after it ended or for a new plan.
func (t *tracker) run(ctx context.Context, p render.ClusterPlan, self int) {
	want := ""
	if len(p.Members) > 1 {
		want = trackerConfig(t.dir, self)
	}
	if t.cmd != nil {
		select {
		case <-t.done:
			slog.Warn("the service that shares connections ended and is started again")
			t.cmd, t.apart = nil, time.Now()
		default:
			if want == t.config {
				return
			}
			t.stop()
		}
	}
	if want == "" || time.Since(t.started) < 5*time.Second {
		return
	}
	t.started, t.config = time.Now(), want
	if err := store.Write(t.file(), []byte(want), 0o600); err != nil {
		slog.Error("cannot share connections", "error", err)
		return
	}
	_ = os.Remove(filepath.Join(t.dir, "conntrackd.lock"))
	_ = os.Remove(filepath.Join(t.dir, "conntrackd.ctl"))
	cmd := exec.Command("conntrackd", "-C", t.file())
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		slog.Error("cannot share connections", "error", err)
		return
	}
	done, asked := make(chan struct{}), &atomic.Int64{}
	t.cmd, t.done, t.asked = cmd, done, asked
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	go func() {
		// It answers once it is ready, which takes longer on a busy machine.
		for range 30 {
			select {
			case <-done:
				return
			case <-time.After(time.Second):
			}
			if t.ask("-n") {
				asked.Store(time.Now().UnixNano())
				// The other member may have asked for ours while nobody
				// answered here, and does not ask again.
				t.ask("-B")
				return
			}
		}
	}()
}

func (t *tracker) stop() {
	if t.cmd == nil {
		return
	}
	_ = t.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-t.done:
	case <-time.After(2 * time.Second):
		_ = t.cmd.Process.Kill()
		<-t.done
	}
	t.cmd, t.started, t.apart = nil, time.Time{}, time.Now()
}

// hush ends conntrackd at once, before this member gives up addresses. The
// kernel then deletes the connections that are hidden behind them, and the other
// member must not hear that, because it goes on with them. run starts it again.
func (t *tracker) hush() {
	if t.cmd == nil {
		return
	}
	_ = t.cmd.Process.Kill()
	<-t.done
	t.cmd, t.started, t.apart = nil, time.Time{}, time.Now()
	_ = os.Remove(filepath.Join(t.dir, "conntrackd.ctl"))
}

// forget deletes connections that are hidden behind an address that the other
// member has now, or that came to it. That member translates them. A second
// translation here would break those that cross the cable. Without the entry,
// they go on if a policy allows them.
func forget(p render.ClusterPlan, now placement) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, i := range p.Ifaces {
		for _, a := range i.Addresses {
			n, err := netip.ParsePrefix(a.Address)
			if err != nil || !n.Addr().Is4() || now.addresses[address{i.Name, a.Address}] {
				continue
			}
			for _, side := range []string{"--reply-dst", "--orig-dst"} {
				// It fails when there are none.
				_ = exec.CommandContext(ctx, "conntrack", "-D", "-f", "ipv4", side, n.Addr().String()).Run()
			}
		}
	}
}

// ask gives conntrackd a command and reports whether it took it.
func (t *tracker) ask(what string) bool {
	if _, err := os.Stat(filepath.Join(t.dir, "conntrackd.ctl")); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "conntrackd", "-C", t.file(), what).CombinedOutput(); err != nil {
		slog.Warn("connections are not shared", "command", what, "error", err, "output", strings.TrimSpace(string(out)))
		return false
	}
	return true
}

// takeOver puts the connections of the other member in the kernel.
func (t *tracker) takeOver() {
	if t.cmd == nil {
		return
	}
	t.ask("-c")
	// Later connections of ours are news for the other one.
	go func() {
		t.ask("-R")
		t.ask("-B")
	}()
}

// resync asks the other member for all its connections and sends ours.
func (t *tracker) resync() {
	if t.cmd == nil || time.Since(t.started) < 2*time.Second {
		return // run does it once it is ready
	}
	go func() {
		t.ask("-n")
		t.ask("-B")
	}()
}
