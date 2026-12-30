package accelerate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Lookups on the firewall: what goes to the plain side, and what stays on this
// machine for the line side.
const (
	plainTable    = "5311"
	plainPriority = "410"
	lineTable     = "5312"
	linePriority  = "401"

	hardware = "02:6e:67:00:00:01" // both ends of the link, so neither has to ask
	inside   = "plain"
)

// network runs things in the network of the plain side. That exists as long as
// this program, and everything about it goes when the program ends.
type network struct{ do chan func() }

// newNetwork starts a thread with a network of its own and returns the path of
// that network.
func newNetwork() (*network, string, error) {
	n := &network{do: make(chan func())}
	type result struct {
		path string
		err  error
	}
	started := make(chan result)
	go func() {
		runtime.LockOSThread() // for good, so nothing else runs there
		err := unix.Unshare(unix.CLONE_NEWNET)
		started <- result{fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid()), err}
		if err != nil {
			return
		}
		for f := range n.do {
			f()
		}
	}()
	r := <-started
	return n, r.path, r.err
}

func (n *network) run(f func() error) error {
	done := make(chan error)
	n.do <- func() { done <- f() }
	return <-done
}

func (n *network) dial(_ context.Context, from, to netip.AddrPort) (*net.TCPConn, error) {
	return anyPort(from, func(from netip.AddrPort) (*net.TCPConn, error) {
		var fd int
		if err := n.run(func() (err error) { fd, err = startConnect(from, to); return err }); err != nil {
			return nil, err
		}
		return connected(fd)
	})
}

func command(ctx context.Context, stdin, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ip(ctx context.Context, line string) error {
	return command(ctx, "", "ip", strings.Fields(line)...)
}

// both runs a command for IPv4 and IPv6. IPv6 may be switched off.
func both(ctx context.Context, lines ...string) error {
	for _, f := range []string{"-4", "-6"} {
		for _, l := range lines {
			if err := ip(ctx, f+" "+l); err != nil {
				if f == "-4" {
					return err
				}
				slog.Warn("IPv6 is not accelerated", "error", err)
				break
			}
		}
	}
	return nil
}

func rules() []string {
	return []string{fmt.Sprintf("fwmark %#x/%#x lookup %s priority %s", MarkIn, MarkIn, plainTable, plainPriority),
		fmt.Sprintf("fwmark %#x/%#x lookup %s priority %s", MarkOut, MarkOut, lineTable, linePriority)}
}

// Everything that arrives in the network of the plain side is for the proxy.
// What belongs to a connection it opened goes there, the rest is new.
var insideRules = fmt.Sprintf(`table inet plain {
  chain arrive {
    type filter hook prerouting priority mangle; policy accept;
    iifname != "%[1]s" accept
    meta l4proto tcp socket transparent 1 meta mark set 1 accept
    meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:%[2]d meta mark set 1 accept
    meta nfproto ipv6 meta l4proto tcp tproxy ip6 to [::1]:%[2]d meta mark set 1 accept
  }
}
`, inside, plainPort)

// connect links the network of the plain side to the firewall.
func (n *network) connect(ctx context.Context, iface, path string) error {
	disconnect(iface)
	if err := ip(ctx, fmt.Sprintf("link add name %s address %s type veth peer name %s address %s netns %s", iface, hardware, inside, hardware, path)); err != nil {
		return err
	}
	if err := n.run(func() error {
		return errors.Join(ip(ctx, "link set lo up"), ip(ctx, "link set "+inside+" arp off up"),
			both(ctx, "route add default dev "+inside, "route add local default dev lo table 1", "rule add fwmark 1 lookup 1"),
			command(ctx, insideRules, "nft", "-f", "-"))
	}); err != nil {
		return err
	}
	if err := ip(ctx, "link set "+iface+" arp off up"); err != nil {
		return err
	}
	r := rules()
	return both(ctx, "route replace default dev "+iface+" table "+plainTable, "route replace local default dev lo table "+lineTable,
		"rule add "+r[0], "rule add "+r[1])
}

// disconnect removes what connect made on the firewall. The rest goes with it.
func disconnect(iface string) {
	ctx := context.Background()
	for _, f := range []string{"-4 ", "-6 "} {
		for _, r := range rules() {
			for ip(ctx, f+"rule del "+r) == nil { //nolint:revive // until there is none
			}
		}
		_ = ip(ctx, f+"route flush table "+lineTable)
	}
	_ = ip(ctx, "link del "+iface)
}

// giveUp drops the right to make networks, which is needed only at the start.
func giveUp() error {
	h := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	bit := uint32(1 << unix.CAP_NET_ADMIN)
	d := [2]unix.CapUserData{{Effective: bit, Permitted: bit, Inheritable: bit}}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d)), 0); e != 0 {
		return e
	}
	return nil
}
