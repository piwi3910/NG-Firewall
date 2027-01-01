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

	"github.com/piwi3910/NG-Firewall/internal/accelerate"
	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ctmark"
	"github.com/piwi3910/NG-Firewall/internal/decrypt"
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
	slices.SortStableFunc(fs, func(a, b flow) int { return int(min(max(b.sent+b.received-a.sent-a.received, -1), 1)) })
	out := api.ConnectionList{Total: len(fs), Connections: []api.Connection{}}
	for _, f := range fs[:min(len(fs), q.Limit)] {
		c := api.Connection{Protocol: f.proto, Source: f.src.String(), Destination: f.dst.String(), SentBytes: f.sent, ReceivedBytes: f.received, FastPath: f.fast}
		if f.state != "" {
			c.State = &f.state
		}
		if f.dport != 0 {
			c.SourcePort, c.DestinationPort = &f.sport, &f.dport
		}
		if f.rdst != f.src {
			s := f.rdst.String()
			c.TranslatedSource = &s
		}
		if f.rsrc != f.dst {
			s := f.rsrc.String()
			c.TranslatedDestination = &s
		}
		if q.TagOf != nil {
			if t := q.TagOf(f.mark); t != "" {
				c.Tag = &t
			}
		}
		if q.BandwidthOf != nil {
			if b := q.BandwidthOf(f.mark); b != "" {
				c.Bandwidth = &b
			}
		}
		if !f.fast {
			c.ExpiresSeconds = &f.expires
		}
		out.Connections = append(out.Connections, c)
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

func cut(ctx context.Context, match func(flow) bool) ([]flow, error) {
	var found []flow
	err := flows(ctx, func(f flow) {
		if match(f) {
			found = append(found, f)
		}
	})
	for _, f := range found {
		args := []string{"-D", "-p", f.proto, "-s", f.src.String(), "-d", f.dst.String()}
		if f.dport != 0 {
			args = append(args, "--sport", strconv.Itoa(f.sport), "--dport", strconv.Itoa(f.dport))
		}
		// It fails when the connection ended meanwhile.
		_ = exec.CommandContext(ctx, "conntrack", args...).Run()
	}
	return found, err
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
