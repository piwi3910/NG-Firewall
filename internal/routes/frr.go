package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// learned are the sources that FRRouting knows more about than the kernel.
var learned = map[string]string{"bgp": "bgp", "ospf": "ospf", "ospf6": "ospf", "isis": "isis", "rip": "rip", "ripng": "ripng", "static": "static"}

// known is a route of FRRouting, as it writes it in JSON.
type known struct {
	Protocol  string `json:"protocol"`
	Vrf       string `json:"vrfName"`
	Table     int    `json:"table"`
	Installed bool   `json:"installed"`
	Selected  bool   `json:"selected"`
	Distance  int    `json:"distance"`
	Metric    int    `json:"metric"`
	Uptime    string `json:"uptime"`
	Hops      []struct {
		IP        string `json:"ip"`
		Interface string `json:"interfaceName"`
		Active    bool   `json:"active"`
	} `json:"nexthops"`
}

func (k known) table() string {
	if k.Vrf == "" || k.Vrf == "default" {
		return "main"
	}
	return k.Vrf
}

// uptime reads how long FRRouting has had a route: 00:12:59, 1d02h03m or 3w4d05h.
func uptime(s string) time.Duration {
	var n [3]int
	if p := strings.Split(s, ":"); len(p) == 3 {
		for i := range p {
			v, err := strconv.Atoi(p[i])
			if err != nil {
				return -1
			}
			n[i] = v
		}
		return time.Duration(n[0])*time.Hour + time.Duration(n[1])*time.Minute + time.Duration(n[2])*time.Second
	}
	units := map[byte]time.Duration{'y': 365 * 24 * time.Hour, 'w': 7 * 24 * time.Hour, 'd': 24 * time.Hour, 'h': time.Hour, 'm': time.Minute, 's': time.Second}
	var sum time.Duration
	for s != "" {
		i := strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' })
		if i <= 0 {
			return -1
		}
		v, _ := strconv.Atoi(s[:i])
		u, ok := units[s[i]]
		if !ok {
			return -1
		}
		sum += time.Duration(v) * u
		s = s[i+1:]
	}
	return sum
}

type place struct {
	table, protocol string
	to              netip.Prefix
}

// details is what FRRouting says: about routes that the kernel has, and the
// candidates, which the kernel does not know.
type details struct {
	installed  map[place]known
	candidates []Route
}

// readKnown reads the answers to one or several commands. Asked for all VRFs,
// newer versions of FRRouting put the routes of each under its name, and older
// ones write one object after the other.
func readKnown(in io.Reader) (details, error) {
	d := details{installed: map[place]known{}}
	dec := json.NewDecoder(in)
	for {
		var answer map[string]json.RawMessage
		if err := dec.Decode(&answer); errors.Is(err, io.EOF) {
			return d, nil
		} else if err != nil {
			return d, err
		}
		for name, b := range answer {
			if b[0] != '{' {
				if err := d.add(name, "", b); err != nil {
					return d, err
				}
				continue
			}
			var routes map[string]json.RawMessage
			if err := json.Unmarshal(b, &routes); err != nil {
				return d, err
			}
			for to, b := range routes {
				if err := d.add(to, name, b); err != nil {
					return d, err
				}
			}
		}
	}
}

// add takes the routes to one network.
func (d *details) add(to, vrf string, b []byte) error {
	p, err := netip.ParsePrefix(to)
	if err != nil {
		return nil
	}
	var ks []known
	if err := json.Unmarshal(b, &ks); err != nil {
		return err
	}
	for _, k := range ks {
		if k.Vrf == "" {
			k.Vrf = vrf
		}
		protocol := learned[k.Protocol]
		if protocol == "" {
			continue
		}
		if k.Installed && k.Selected {
			d.installed[place{k.table(), protocol, p}] = k
			continue
		}
		r := Route{Table: k.table(), Destination: p, Protocol: protocol, Metric: k.Metric, Distance: k.Distance, Age: uptime(k.Uptime)}
		for _, h := range k.Hops {
			a, _ := netip.ParseAddr(h.IP)
			r.Hops = append(r.Hops, Hop{a, h.Interface, h.Active})
		}
		d.candidates = append(d.candidates, r)
	}
	return nil
}

// fill adds what the kernel does not know about a route.
func (d details) fill(r *Route) {
	k, ok := d.installed[place{r.Table, r.Protocol, r.Destination}]
	if !ok || !r.Used {
		return
	}
	// FRRouting gives every route the same metric in the kernel.
	r.Distance, r.Metric, r.Age = k.Distance, k.Metric, uptime(k.Uptime)
}

// Show runs commands of FRRouting and returns what they print.
type Show func(ctx context.Context, commands ...string) ([]byte, error)

// Vtysh asks the real FRRouting.
func Vtysh(ctx context.Context, commands ...string) ([]byte, error) {
	var args []string
	for _, c := range commands {
		args = append(args, "-c", c)
	}
	return exec.CommandContext(ctx, "vtysh", args...).Output()
}

func (s Show) details(ctx context.Context, commands ...string) details {
	if s == nil || len(commands) == 0 {
		return details{}
	}
	b, err := s(ctx, commands...)
	d := details{}
	if err == nil {
		d, err = readKnown(bytes.NewReader(b))
	}
	if err != nil && ctx.Err() == nil {
		// The routes of the kernel are still right.
		slog.Warn("asking FRRouting for its routes failed", "err", err)
	}
	return d
}

func (s Show) all(ctx context.Context) details {
	return s.details(ctx, "show ip route vrf all json", "show ipv6 route vrf all json")
}

// of asks only about these routes.
func (s Show) of(ctx context.Context, rs []Route, vrfs []string) details {
	var commands []string
	seen := map[place]bool{}
	for _, r := range rs {
		at := place{table: r.Table, to: r.Destination}
		if seen[at] {
			continue
		}
		seen[at] = true
		c := "show ip route "
		if r.Destination.Addr().Is6() {
			c = "show ipv6 route "
		}
		if r.Table != "main" {
			if !contains(vrfs, r.Table) {
				continue // the table of a policy route
			}
			c += "vrf " + r.Table + " "
		}
		commands = append(commands, c+r.Destination.String()+" json")
	}
	return s.details(ctx, commands...)
}
