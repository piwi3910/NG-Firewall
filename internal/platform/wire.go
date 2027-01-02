package platform

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// A virtual machine can be in the network of a port that is no bridge. It is then a
// device on that cable with its whole address: nothing is translated. The port keeps its
// name, address and settings, and the rules here pass on frames between three places:
// the cable, the firewall itself and the machine.

// plug is the cable of a running machine at a port.
type plug struct{ Link, MAC string }

// wireTable begins the names of the tables with the rules of a port.
const wireTable = "kvguard-plugs-"

// wiring returns the rules that connect plugs to port, which has the hardware address
// mac: those for nft, and the arguments of each call of tc.
func wiring(port, mac string, plugs []plug) (rules string, tc [][]string) {
	var b strings.Builder
	p := func(s string, a ...any) { fmt.Fprintf(&b, s+"\n", a...) }
	const many = "01:00:00:00:00:00"
	var macs []string
	for _, x := range plugs {
		macs = append(macs, x.MAC)
	}
	table := "netdev " + wireTable + port
	p("table %s\ndelete table %s\ntable %s {", table, table, table)
	p("  chain plugs {")
	// What belongs to a VLAN on this port is another network.
	p("    ether type { 8021q, 8021ad } return")
	p("    ether daddr & ff:ff:ff:ff:ff:f0 == 01:80:c2:00:00:00 return") // between switches
	for _, x := range plugs {
		p("    ether daddr %s fwd to %q", x.MAC, x.Link)
	}
	for _, x := range plugs {
		p("    ether daddr & %s == %s dup to %q", many, many, x.Link)
	}
	p("  }")
	p("  chain received {\n    type filter hook ingress device %q priority -500; policy accept;", port)
	// A machine sent it, and the others have it already.
	p("    ether saddr { %s } return\n    jump plugs\n  }", strings.Join(macs, ", "))
	p("  chain sent {\n    type filter hook egress device %q priority 500; policy accept;\n    jump plugs\n  }\n}", port)

	for _, x := range plugs {
		prio := 0
		filter := func(protocol, match string) []string {
			prio++
			return append([]string{"filter", "add", "dev", x.Link, "ingress", "protocol", protocol, "prio", fmt.Sprint(prio)}, strings.Fields(match)...)
		}
		into := func(s string) string { return "action mirred " + s }
		own := "flower src_mac " + x.MAC + " "
		tc = append(tc, []string{"qdisc", "replace", "dev", x.Link, "clsact"}, []string{"filter", "del", "dev", x.Link, "ingress"},
			filter("802.1q", "matchall action drop"),
			// Its address comes from Kubernetes. Another server must not answer first.
			filter("ip", own+"ip_proto udp dst_port 67 action drop"),
			// The kernel takes it for a frame to somebody else, because it came in at the other link.
			filter("all", own+"dst_mac "+mac+" action skbedit ptype host pipe "+into("ingress redirect dev "+port)))
		all := own + "dst_mac " + many + "/" + many + " " + into("egress mirror dev "+port)
		for _, y := range plugs {
			if y != x {
				tc = append(tc, filter("all", own+"dst_mac "+y.MAC+" "+into("egress redirect dev "+y.Link)))
				all += " pipe " + into("egress mirror dev "+y.Link)
			}
		}
		tc = append(tc, filter("all", all+" pipe "+into("ingress redirect dev "+port)),
			filter("all", own+into("egress redirect dev "+port)),
			// With the hardware address of another device.
			filter("all", "matchall action drop"))
	}
	return b.String(), tc
}

func call(ctx context.Context, input, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = strings.NewReader(input)
	out, err := c.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// plugsAt lists the running machines of all that are at ports, by port.
func plugsAt(all map[string]render.Attachment) map[string][]plug {
	out := map[string][]plug{}
	for pod, a := range all {
		link := LinkName(pod)
		if a.Port == "" {
			continue
		}
		if _, err := net.InterfaceByName(link); err == nil {
			out[a.Port] = append(out[a.Port], plug{link, a.MAC})
		}
	}
	for _, l := range out {
		slices.SortFunc(l, func(a, b plug) int { return strings.Compare(a.MAC, b.MAC) })
	}
	return out
}

// Wire connects the running machines of all to their ports. done has what was done
// before, to do only what changed; nil does everything.
func Wire(ctx context.Context, all map[string]render.Attachment, done map[string]string) error {
	// The plugin for Kubernetes and the manager can come at the same time.
	lock, err := os.OpenFile("/run/kvguard-plugs.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	var errs []error
	want := plugsAt(all)
	for port, plugs := range want {
		i, err := net.InterfaceByName(port)
		if err != nil {
			delete(done, port)
			continue // not there at the moment
		}
		state := fmt.Sprint(i.Index, i.HardwareAddr)
		for _, x := range plugs {
			if l, err := net.InterfaceByName(x.Link); err == nil {
				state += fmt.Sprint(" ", l.Index, x)
			}
		}
		if done[port] == state {
			continue
		}
		if err := wire(ctx, port, i.HardwareAddr.String(), plugs); err != nil {
			errs = append(errs, err)
			delete(done, port)
		} else if done != nil {
			done[port] = state
		}
	}
	if done == nil {
		return errors.Join(errs...)
	}
	const known = "\x00" // whether what an earlier run left was looked for
	if _, ok := done[known]; !ok {
		out, err := call(ctx, "", "/usr/sbin/nft", "list", "tables", "netdev")
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		for l := range strings.Lines(out) {
			if port, ok := strings.CutPrefix(strings.TrimSpace(l), "table netdev "+wireTable); ok && done[port] == "" {
				done[port] = "earlier"
			}
		}
		done[known] = "yes"
	}
	for port := range done {
		if port != known && want[port] == nil {
			_, err := call(ctx, fmt.Sprintf("table netdev %[1]s\ndelete table netdev %[1]s\n", wireTable+port), "/usr/sbin/nft", "-f", "-")
			errs = append(errs, err, hear(ctx, port, nil))
			delete(done, port)
		}
	}
	return errors.Join(errs...)
}

func wire(ctx context.Context, port, mac string, plugs []plug) error {
	rules, calls := wiring(port, mac, plugs)
	for _, c := range calls {
		if _, err := call(ctx, "", "/usr/sbin/tc", c...); err != nil && c[1] != "del" {
			return err
		}
	}
	if _, err := call(ctx, rules, "/usr/sbin/nft", "-f", "-"); err != nil {
		return err
	}
	return hear(ctx, port, plugs)
}

// hear lets the card of port take frames for the machines too, and no longer for those
// that left.
func hear(ctx context.Context, port string, plugs []plug) error {
	out, err := call(ctx, "", "/usr/sbin/bridge", "fdb", "show", "dev", port)
	if err != nil {
		return nil //nolint:nilerr // the port is gone, and what it heard with it
	}
	heard := map[string]bool{}
	for l := range strings.Lines(out) {
		if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(f[0], "52:54:") && slices.Contains(f, "self") {
			heard[f[0]] = true
		}
	}
	var errs []error
	for _, x := range plugs {
		if !heard[x.MAC] {
			_, err := call(ctx, "", "/usr/sbin/bridge", "fdb", "add", x.MAC, "dev", port, "self", "permanent")
			errs = append(errs, err)
		}
		delete(heard, x.MAC)
	}
	for m := range heard {
		_, err := call(ctx, "", "/usr/sbin/bridge", "fdb", "del", m, "dev", port, "self")
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Lease is what a DHCP server told a port about its network.
type Lease struct {
	Network netip.Prefix // with the address of the firewall
	Router  string
	DNS     []string
}

// leasesDir is where systemd-networkd keeps its leases, by the number of the port.
const leasesDir = "/run/systemd/netif/leases"

// Learned reads the lease of a port.
func Learned(port string) (Lease, error) {
	i, err := net.InterfaceByName(port)
	if err != nil {
		return Lease{}, err
	}
	l, err := readLease(filepath.Join(leasesDir, fmt.Sprint(i.Index)))
	if err != nil {
		return l, fmt.Errorf("%s has no address from a DHCP server at the moment", port)
	}
	return l, nil
}

func readLease(file string) (Lease, error) {
	f, err := os.Open(file)
	if err != nil {
		return Lease{}, err
	}
	defer f.Close()
	v := map[string]string{}
	for s := bufio.NewScanner(f); s.Scan(); {
		if k, x, ok := strings.Cut(s.Text(), "="); ok {
			v[k] = x
		}
	}
	a, err := netip.ParseAddr(v["ADDRESS"])
	if err != nil {
		return Lease{}, err
	}
	m, err := netip.ParseAddr(v["NETMASK"])
	if err != nil || !m.Is4() {
		return Lease{}, fmt.Errorf("no network in %s", file)
	}
	bits, _ := net.IPMask(m.AsSlice()).Size()
	l := Lease{Network: netip.PrefixFrom(a, bits), DNS: strings.Fields(v["DNS"])}
	if r := strings.Fields(v["ROUTER"]); len(r) > 0 {
		l.Router = r[0]
	}
	if len(l.DNS) == 0 && l.Router != "" {
		l.DNS = []string{l.Router}
	}
	return l, nil
}

// Places reads where the configuration puts containers and machines.
func Places() (map[string]render.Attachment, error) {
	b, err := os.ReadFile(render.NetworksFile)
	if err != nil {
		return nil, err
	}
	var all map[string]render.Attachment
	return all, json.Unmarshal(b, &all)
}
