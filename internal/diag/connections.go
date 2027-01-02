// Package diag answers questions about traffic: what is connected now, who
// uses the line, which rule decides, and what is on the wire.
package diag

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/search"
)

// flow is one line of the connection table of the kernel.
type flow struct {
	proto    string
	state    string
	expires  int
	fast     bool
	src, dst netip.Addr // as the sender wrote them
	sport    int
	dport    int
	rsrc     netip.Addr // who answers
	rdst     netip.Addr // who the answer is for
	rport    int        // port that answers
	sent     int64
	received int64
	mark     uint32
	zone     uint16 // of the direction from the sender
}

func (f flow) key() string {
	return fmt.Sprint(f.proto, f.src, f.sport, f.dst, f.dport, f.rsrc, f.rdst)
}

func parseFlow(line string) (flow, bool) {
	w := strings.Fields(line)
	if len(w) < 6 || (w[0] != "ipv4" && w[0] != "ipv6") {
		return flow{}, false
	}
	f := flow{proto: w[2]}
	if f.proto == "unknown" {
		f.proto = w[3]
	}
	rest := w[4:]
	if n, err := strconv.Atoi(rest[0]); err == nil {
		f.expires = n
		rest = rest[1:]
	}
	seen := map[string]int{}
	for _, x := range rest {
		k, v, ok := strings.Cut(x, "=")
		if !ok {
			if x == "[OFFLOAD]" || x == "[HW_OFFLOAD]" {
				f.fast = true
			} else if !strings.HasPrefix(x, "[") && f.state == "" {
				f.state = x
			}
			continue
		}
		second := seen[k] > 0
		seen[k]++
		switch k {
		case "zone":
			if v == strconv.Itoa(decrypt.Zone) || v == strconv.Itoa(accelerate.Zone) {
				return f, false // the inside of a connection that is listed already
			}
		case "zone-orig":
			n, _ := strconv.ParseUint(v, 10, 16)
			f.zone = uint16(n)
		case "src", "dst":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return f, false
			}
			switch {
			case k == "src" && !second:
				f.src = a
			case k == "dst" && !second:
				f.dst = a
			case k == "src":
				f.rsrc = a
			default:
				f.rdst = a
			}
		case "sport", "dport":
			n, _ := strconv.Atoi(v)
			switch {
			case k == "sport" && !second:
				f.sport = n
			case !second:
				f.dport = n
			case k == "sport":
				f.rport = n
			}
		case "mark":
			n, _ := strconv.ParseUint(v, 10, 32)
			f.mark = uint32(n)
		case "bytes":
			n, _ := strconv.ParseInt(v, 10, 64)
			if second {
				f.received = n
			} else {
				f.sent = n
			}
		}
	}
	return f, f.src.IsValid() && f.rdst.IsValid()
}

func parseFlows(r io.Reader, each func(flow)) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if f, ok := parseFlow(sc.Text()); ok {
			each(f)
		}
	}
	return sc.Err()
}

func flows(ctx context.Context, each func(flow)) error {
	for _, family := range []string{"ipv4", "ipv6"} {
		cmd := exec.CommandContext(ctx, "conntrack", "-L", "-o", "extended", "-f", family)
		var errOut bytes.Buffer
		cmd.Stderr = &errOut
		out, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		perr := parseFlows(out, each)
		if err := cmd.Wait(); err != nil {
			return fmt.Errorf("reading connections: %w: %s", err, strings.TrimSpace(errOut.String()))
		}
		if perr != nil {
			return perr
		}
	}
	return nil
}

// Filter picks connections. Zero values match everything.
type Filter struct {
	Network  netip.Prefix
	Port     int
	Protocol string
	Limit    int
	Tag      string
	// TagOf names the tag in the mark of a connection.
	TagOf func(mark uint32) string
	// BandwidthOf does the same for the bandwidth.
	BandwidthOf func(mark uint32) string
	// NameOf gives the name and the hardware address of a device.
	NameOf func(address string) (name, mac string)
	Search string // in the language of the package search
	Sort   string // one of the fields, with a minus in front for the largest first
	Values int    // how many values of each field to count, none when zero
	// Own are the addresses of the firewall. Loopback always is.
	Own     map[netip.Addr]bool
	HideOwn bool // leaves out what the firewall says to itself
}

// row is a connection with what a search can ask for. The first value of a
// field is the one to sort by and to show.
type row struct {
	flow
	tag, bandwidth, name, mac string
	own                       bool
}

// itself reports whether both ends are the firewall. Who answers counts, because
// a service may have an address that leads back to the firewall.
func (q Filter) itself(f flow) bool {
	mine := func(a netip.Addr) bool { return a.IsLoopback() || q.Own[a.Unmap()] }
	return mine(f.src) && mine(f.rsrc)
}

func some(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.Unmap().String()
}

func port(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

var fields = map[string]func(r row) []string{
	"protocol": func(r row) []string {
		if strings.HasPrefix(r.proto, "icmp") {
			return []string{r.proto, "icmp"}
		}
		return []string{r.proto}
	},
	"state": func(r row) []string {
		if r.fast {
			return []string{"fast path", r.state}
		}
		return []string{r.state}
	},
	"source":      func(r row) []string { return []string{some(r.src), some(r.rdst)} },
	"destination": func(r row) []string { return []string{some(r.dst), some(r.rsrc)} },
	"address":     func(r row) []string { return []string{some(r.src), some(r.dst), some(r.rsrc), some(r.rdst)} },
	"device":      func(r row) []string { return []string{r.name, r.mac} },
	"port":        func(r row) []string { return []string{port(r.dport), r.proto + " " + port(r.dport)} },
	"sent":        func(r row) []string { return []string{strconv.FormatInt(r.sent, 10)} },
	"received":    func(r row) []string { return []string{strconv.FormatInt(r.received, 10)} },
	"traffic":     func(r row) []string { return []string{strconv.FormatInt(r.sent+r.received, 10)} },
	"tag":         func(r row) []string { return []string{r.tag} },
	"bandwidth":   func(r row) []string { return []string{r.bandwidth} },
}

// counted are the fields that have the same values again and again.
var counted = []string{"protocol", "state", "source", "destination", "device", "port", "tag", "bandwidth"}

// Sorts reports whether connections can be sorted by s.
func Sorts(s string) bool {
	f, _ := search.Order(s)
	return s == "" || fields[f] != nil
}

func (r row) is(t search.Term) bool {
	if t.Field != "" {
		return slices.ContainsFunc(fields[t.Field](r), t.Is)
	}
	for _, f := range fields {
		if slices.ContainsFunc(f(r), t.In) {
			return true
		}
	}
	return false
}

func (q Filter) match(f flow) bool {
	if q.Protocol != "" && !strings.EqualFold(q.Protocol, f.proto) && (q.Protocol != "icmp" || !strings.HasPrefix(f.proto, "icmp")) {
		return false
	}
	if q.Port != 0 && q.Port != f.dport {
		return false
	}
	if q.Tag != "" && (q.TagOf == nil || q.TagOf(f.mark) != q.Tag) {
		return false
	}
	return !q.Network.IsValid() || slices.ContainsFunc([]netip.Addr{f.src, f.dst, f.rsrc, f.rdst}, q.Network.Contains)
}

// Connections lists tracked connections, the largest first.
func Connections(ctx context.Context, q Filter) (api.ConnectionList, error) {
	var fs []flow
	err := flows(ctx, func(f flow) {
		if q.match(f) {
			fs = append(fs, f)
		}
	})
	return list(fs, q), err
}

func list(fs []flow, q Filter) api.ConnectionList {
	words := search.Parse(q.Search, func(f string) bool { return fields[f] != nil })
	named := map[netip.Addr][2]string{}
	name := func(a netip.Addr) (string, string) {
		n, ok := named[a]
		if !ok && q.NameOf != nil {
			n[0], n[1] = q.NameOf(some(a))
			named[a] = n
		}
		return n[0], n[1]
	}
	var rows []row
	own := 0
	for _, f := range fs {
		r := row{flow: f, own: q.itself(f)}
		if q.TagOf != nil {
			r.tag = q.TagOf(f.mark)
		}
		if q.BandwidthOf != nil {
			r.bandwidth = q.BandwidthOf(f.mark)
		}
		// Who began, or the device that somebody outside reached.
		if r.name, r.mac = name(f.src); r.name == "" && r.mac == "" {
			r.name, r.mac = name(f.rsrc)
		}
		if !words.Match(r.is) {
			continue
		}
		if r.own {
			own++
		}
		if !r.own || !q.HideOwn {
			rows = append(rows, r)
		}
	}
	by, down := search.Order(cmp.Or(q.Sort, "-traffic"))
	slices.SortStableFunc(rows, func(a, b row) int {
		return cmp.Or(search.Compare(fields[by](a)[0], fields[by](b)[0], down), cmp.Compare(b.sent+b.received, a.sent+a.received))
	})
	out := api.ConnectionList{Total: len(rows), Own: &own, Connections: []api.Connection{}}
	if q.Values > 0 {
		top := counts(rows, q.Values)
		out.Top = &top
	}
	optional := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	for _, f := range rows[:min(len(rows), q.Limit)] {
		c := api.Connection{Protocol: f.proto, Source: f.src.String(), Destination: f.dst.String(), SentBytes: f.sent, ReceivedBytes: f.received, FastPath: f.fast,
			State: optional(f.state), Tag: optional(f.tag), Bandwidth: optional(f.bandwidth), DeviceName: optional(f.name)}
		if f.dport != 0 {
			c.SourcePort, c.DestinationPort = &f.sport, &f.dport
		}
		if f.rdst != f.src {
			c.TranslatedSource = optional(f.rdst.String())
		}
		if f.rsrc != f.dst {
			c.TranslatedDestination = optional(f.rsrc.String())
		}
		if f.own {
			c.Own = &f.own
		}
		if !f.fast {
			c.ExpiresSeconds = &f.expires
		}
		out.Connections = append(out.Connections, c)
	}
	return out
}

// counts says what the connections have in common, the most frequent first.
func counts(rows []row, most int) []api.EventTop {
	out := []api.EventTop{}
	for _, k := range counted {
		n := map[string]int{}
		for _, r := range rows {
			if v := fields[k](r)[0]; v != "" {
				n[v]++
			}
		}
		t := api.EventTop{Field: k, Values: []api.EventCount{}}
		for v, c := range n {
			t.Values = append(t.Values, api.EventCount{Value: v, Count: c})
		}
		slices.SortFunc(t.Values, func(a, b api.EventCount) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Value, b.Value))
		})
		t.Values = t.Values[:min(len(t.Values), most)]
		out = append(out, t)
	}
	return out
}

// Tracked is an open connection as the policies see it, after a port forward.
type Tracked struct {
	Protocol     string
	Source, Dest netip.Addr
	SrcPort      int
	DstPort      int
}

// Cut ends the connections that go to or come from an address that matches.
func Cut(ctx context.Context, match func(netip.Addr) bool) error {
	_, err := cut(ctx, func(f flow) bool { return match(f.src) || match(f.dst) || match(f.rsrc) })
	return err
}

// CutThese ends the connections that match, and returns them.
func CutThese(ctx context.Context, match func(Tracked) bool) ([]Tracked, error) {
	found, err := cut(ctx, func(f flow) bool { return match(f.tracked()) })
	out := make([]Tracked, 0, len(found))
	for _, f := range found {
		out = append(out, f.tracked())
	}
	return out, err
}

func (f flow) tracked() Tracked {
	return Tracked{f.proto, f.src.Unmap(), f.rsrc.Unmap(), f.sport, cmp.Or(f.rport, f.dport)}
}

// cutRounds is how often cut looks whether a connection is still there.
const cutRounds = 3

// cut ends the connections that match and makes sure of it. While the kernel
// lists them, one can be missing because its table changes at that moment.
func cut(ctx context.Context, match func(flow) bool) ([]flow, error) {
	return cutUntil(ctx, match, flows, func(f flow) error {
		args := []string{"-D", "-p", f.proto, "-s", f.src.String(), "-d", f.dst.String()}
		if f.dport != 0 {
			args = append(args, "--sport", strconv.Itoa(f.sport), "--dport", strconv.Itoa(f.dport))
		}
		out, err := exec.CommandContext(ctx, "conntrack", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
		}
		return nil
	})
}

func cutUntil(ctx context.Context, match func(flow) bool, list func(context.Context, func(flow)) error, end func(flow) error) ([]flow, error) {
	var found []flow
	known := map[string]bool{}
	var failed error
	for n := range cutRounds {
		if n > 0 {
			select {
			case <-ctx.Done():
				return found, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		var left []flow
		// Later, a new connection that the policies allow may be there. Only one on
		// the fast path, or one that was to end, is a remainder.
		err := list(ctx, func(f flow) {
			if match(f) && (n == 0 || f.fast || known[f.key()]) {
				left = append(left, f)
			}
		})
		if err != nil {
			return found, err
		}
		if n > 0 && len(left) == 0 {
			return found, nil
		}
		failed = nil
		for _, f := range left {
			if !known[f.key()] {
				known[f.key()] = true
				found = append(found, f)
			}
			// It also fails when the connection ended meanwhile, so the next round decides.
			if err := end(f); err != nil {
				failed = err
			}
		}
	}
	if failed != nil {
		return found, fmt.Errorf("a connection could not be ended: %w", failed)
	}
	return found, nil
}

var withPorts = map[string]uint8{"tcp": 6, "udp": 17, "dccp": 33, "sctp": 132, "udplite": 136}

// Mark changes bits in the marks of open connections. change gets the mark of a
// connection and returns the new value of the bits in mask. Connections that end
// on one of the ports own of the firewall are left alone.
func Mark(ctx context.Context, mask uint32, own []int, change func(mark uint32) uint32) error {
	var all []ctmark.Change
	err := flows(ctx, func(f flow) {
		to, proto := change(f.mark)&mask, withPorts[f.proto]
		if proto == 0 || to == f.mark&mask || f.rsrc != f.dst && slices.Contains(own, f.rport) {
			return
		}
		all = append(all, ctmark.Change{Protocol: proto, Mark: to, Mask: mask, Zone: f.zone,
			From: netip.AddrPortFrom(f.src, uint16(f.sport)), To: netip.AddrPortFrom(f.dst, uint16(f.dport))})
	})
	if err != nil {
		return err
	}
	return ctmark.Set(all)
}
