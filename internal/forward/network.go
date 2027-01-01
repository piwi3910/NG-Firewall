package forward

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	backTable    = "5313"
	backPriority = "402"
	hardware     = "02:6e:67:00:00:02" // all ends of the links, so none has to ask

	// Marks inside the network of the proxy: for packets that arrived, and
	// from this number on for each zone.
	arrived, firstZone = 1, 100

	connectWithin = 10 * time.Second
	// freshFor is how long a look at the neighbours counts.
	freshFor = 20 * time.Second
	// maxSenders limits the list of hardware addresses in the kernel.
	maxSenders = 4096
)

var keepAlive = net.KeepAliveConfig{Enable: true, Idle: 2 * time.Minute, Interval: 30 * time.Second, Count: 6}

// network is where the connections for devices begin. It exists as long as
// this program, and everything about it goes when the program ends.
type network struct {
	do chan func()

	mu         sync.Mutex
	neighbours map[netip.Addr]string
	looked     time.Time
	senders    map[netip.Addr]string // in the kernel
}

func newNetwork() (*network, string, error) {
	n := &network{do: make(chan func()), senders: map[netip.Addr]string{}}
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

func command(ctx context.Context, stdin, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ip(ctx context.Context, format string, args ...any) error {
	return command(ctx, "", "ip", strings.Fields(fmt.Sprintf(format, args...))...)
}

// both runs commands for IPv4 and IPv6. IPv6 may be switched off.
func both(ctx context.Context, lines ...string) error {
	for _, f := range []string{"-4", "-6"} {
		for _, l := range lines {
			if err := ip(ctx, "%s %s", f, l); err != nil {
				if f == "-4" {
					return err
				}
				slog.Warn("the proxy works without IPv6", "error", err)
				break
			}
		}
	}
	return nil
}

var backRule = fmt.Sprintf("fwmark %#x/%#x lookup %s priority %s", Mark, MarkMask, backTable, backPriority)

// insideRules let only answers in, and put the hardware address of the device
// on what goes out.
func insideRules(zones []ZoneSettings) string {
	var b strings.Builder
	b.WriteString(`table inet proxy {
  chain arrive {
    type filter hook prerouting priority mangle; policy drop;
    iifname "lo" accept
    meta l4proto { tcp, udp } socket transparent 1 meta mark set 1 accept
    meta l4proto { icmp, ipv6-icmp } accept
  }
}
table netdev proxy {
  map senders4 { type ipv4_addr : ether_addr; }
  map senders6 { type ipv6_addr : ether_addr; }
`)
	for i, z := range zones {
		fmt.Fprintf(&b, `  chain out%d {
    type filter hook egress device "%s" priority 0; policy accept;
    ether saddr set ip saddr map @senders4
    ether saddr set ip6 saddr map @senders6
  }
`, i, z.Interface)
	}
	b.WriteString("}\n")
	return b.String()
}

// connect links the network to the firewall: one interface for each zone, and
// one for all answers.
func (n *network) connect(ctx context.Context, zones []ZoneSettings, path string) error {
	disconnect()
	names := []string{Back}
	for _, z := range zones {
		names = append(names, z.Interface)
	}
	for _, name := range names {
		if err := ip(ctx, "link add name %s address %s type veth peer name %s address %s netns %s", name, hardware, name, hardware, path); err != nil {
			return err
		}
	}
	inside := []string{"route add local default dev lo table 1", fmt.Sprintf("rule add fwmark %d lookup 1 priority 10", arrived)}
	for i := range zones {
		inside = append(inside, fmt.Sprintf("route add default dev %s table %d", zones[i].Interface, firstZone+i), fmt.Sprintf("rule add fwmark %d lookup %d priority %d", firstZone+i, firstZone+i, firstZone+i))
	}
	if err := n.run(func() error {
		if err := ip(ctx, "link set lo up"); err != nil {
			return err
		}
		for _, name := range names {
			if err := ip(ctx, "link set %s arp off up", name); err != nil {
				return err
			}
		}
		return errors.Join(both(ctx, inside...), command(ctx, insideRules(zones), "nft", "-f", "-"))
	}); err != nil {
		return err
	}
	for i, name := range names {
		if err := ip(ctx, "link set %s arp off up", name); err != nil {
			return err
		}
		if name == Back {
			continue
		}
		// A rule that sends a connection to a service on the firewall needs an
		// address on the interface it came from.
		if err := ip(ctx, "addr add 198.19.0.%d/32 dev %s", i, name); err != nil {
			return err
		}
		if err := ip(ctx, "addr add fd6e:6767::%d/128 dev %s nodad", i, name); err != nil {
			slog.Warn("the proxy works without IPv6", "error", err)
		}
	}
	return both(ctx, "route replace default dev "+Back+" table "+backTable, "rule add "+backRule)
}

// disconnect removes what connect made on the firewall, also what was left by
// an earlier run that ended badly. The interfaces go with the network.
func disconnect() {
	ctx := context.Background()
	for _, f := range []string{"-4", "-6"} {
		for ip(ctx, "%s rule del %s", f, backRule) == nil { //nolint:revive // until there is none
		}
		_ = ip(ctx, "%s route flush table %s", f, backTable)
	}
	out, err := exec.Command("ip", "-j", "link", "show", "type", "veth").Output()
	var links []struct {
		Name string `json:"ifname"`
	}
	if err != nil || json.Unmarshal(out, &links) != nil {
		return
	}
	for _, l := range links {
		if strings.HasPrefix(l.Name, "proxy-") {
			_ = ip(ctx, "link del %s", l.Name)
		}
	}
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

func sockaddr(a netip.AddrPort) unix.Sockaddr {
	if a.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
}

// open makes a socket that speaks in the name of from and begins to connect it.
func (n *network) open(kind, zone int, from netip.Addr, to netip.AddrPort) (net.Conn, error) {
	domain, level, opt := unix.AF_INET6, unix.SOL_IPV6, unix.IPV6_TRANSPARENT
	if to.Addr().Is4() {
		domain, level, opt = unix.AF_INET, unix.SOL_IP, unix.IP_TRANSPARENT
	}
	fd := -1
	if err := n.run(func() (err error) {
		fd, err = unix.Socket(domain, kind|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		return err
	}); err != nil {
		return nil, err
	}
	err := errors.Join(unix.SetsockoptInt(fd, level, opt, 1), unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1),
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, firstZone+zone))
	if err == nil {
		// The kernel would pick among the few ports that fit any server.
		for range 8 {
			if err = unix.Bind(fd, sockaddr(netip.AddrPortFrom(from, uint16(10000+rand.IntN(50000))))); err != unix.EADDRINUSE { //nolint:errorlint // as it comes from the kernel
				break
			}
		}
	}
	if err == nil {
		if err = unix.Connect(fd, sockaddr(to)); err == unix.EINPROGRESS { //nolint:errorlint // as it comes from the kernel
			err = nil
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "connection")
	defer f.Close()
	return net.FileConn(f)
}

func (n *network) dial(ctx context.Context, zone int, from netip.Addr, to netip.AddrPort) (*net.TCPConn, error) {
	x, err := n.open(unix.SOCK_STREAM, zone, from, to)
	if err != nil {
		return nil, err
	}
	c := x.(*net.TCPConn)
	end := context.AfterFunc(ctx, func() { _ = c.SetWriteDeadline(time.Unix(1, 0)) })
	defer end()
	_ = c.SetWriteDeadline(time.Now().Add(connectWithin))
	raw, err := c.SyscallConn()
	if err == nil {
		var failed error
		err = raw.Write(func(fd uintptr) bool {
			var code int
			if code, failed = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR); failed == nil && code != 0 {
				failed = unix.Errno(code)
			}
			if failed != nil {
				return true
			}
			_, e := unix.Getpeername(int(fd))
			return e == nil
		})
		err = errors.Join(err, failed)
	}
	if err == nil && !end() {
		err = ctx.Err()
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetWriteDeadline(time.Time{})
	_ = c.SetNoDelay(true)
	_ = c.SetKeepAliveConfig(keepAlive)
	return c, nil
}

// look reads which device has which address. The caller holds the lock.
func (n *network) look() {
	out, err := exec.Command("ip", "-j", "neigh", "show").Output()
	var seen []struct {
		Dst    string `json:"dst"`
		Lladdr string `json:"lladdr"`
	}
	if err != nil || json.Unmarshal(out, &seen) != nil {
		return
	}
	n.neighbours, n.looked = map[netip.Addr]string{}, time.Now()
	for _, s := range seen {
		if a, err := netip.ParseAddr(s.Dst); err == nil {
			if mac, err := net.ParseMAC(s.Lladdr); err == nil && len(mac) == 6 {
				n.neighbours[a] = mac.String()
			}
		}
	}
}

// announce tells the kernel the hardware address of a device, because
// policies can go by that. One behind a router or a tunnel has none.
func (n *network) announce(ctx context.Context, a netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.neighbours[a]; !ok || time.Since(n.looked) > freshFor {
		n.look()
	}
	mac := n.neighbours[a]
	if mac == n.senders[a] {
		return
	}
	if len(n.senders) >= maxSenders {
		n.senders = map[netip.Addr]string{} // those that are still here come back
	}
	if delete(n.senders, a); mac != "" {
		n.senders[a] = mac
	}
	sets := map[bool][]string{}
	for a, m := range n.senders {
		sets[a.Is4()] = append(sets[a.Is4()], a.String()+" : "+m)
	}
	var b strings.Builder
	for _, v4 := range []bool{true, false} {
		name := "senders6"
		if v4 {
			name = "senders4"
		}
		fmt.Fprintf(&b, "flush map netdev proxy %s\n", name)
		if l := sets[v4]; len(l) > 0 {
			fmt.Fprintf(&b, "add element netdev proxy %s { %s }\n", name, strings.Join(l, ", "))
		}
	}
	if err := n.run(func() error { return command(ctx, b.String(), "nft", "-f", "-") }); err != nil {
		slog.Error("policies do not recognise a device by its hardware address", "error", err)
		delete(n.senders, a)
	}
}

// other finds an address of the same device of the other IP version, for
// servers that only have that one.
func (n *network) other(a netip.Addr) (netip.Addr, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	mac := n.neighbours[a]
	if mac == "" {
		return netip.Addr{}, false
	}
	var found []netip.Addr
	for b, m := range n.neighbours {
		if m == mac && b.Is4() != a.Is4() && b.IsGlobalUnicast() {
			found = append(found, b)
		}
	}
	// A router has the same hardware address for everybody behind it.
	if len(found) == 0 || len(found) > 8 {
		return netip.Addr{}, false
	}
	slices.SortFunc(found, netip.Addr.Compare)
	return found[len(found)-1], true
}
