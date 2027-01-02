package sdwan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	protocol = "201" // marks our routes
	// DefaultTable is a table with only the default route over the best line comes just before
	// the main one, of which the more specific routes are looked at first.
	DefaultTable = 19999
	ruleSpecific = 32700
	ruleDefault  = 32701
	lastMetric   = 4294967290
)

// kernelRoute is a route as the ip program writes it.
type kernelRoute struct {
	Type    string `json:"type"`
	Dst     string `json:"dst"`
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
	Metric  int64  `json:"metric"`
	Table   string `json:"table"`
	Source  string `json:"prefsrc"`
	// Onlink says that the gateway is outside the networks of the interface, as
	// with providers that give a single address.
	Onlink bool `json:"-"`
}

func (r kernelRoute) normal() kernelRoute {
	if r.Type == "" || r.Type == "1" {
		r.Type = "unicast"
	}
	if r.Type == "7" || r.Type == "unreachable" {
		r.Type, r.Dev = "unreachable", "" // shown on lo for IPv6
	}
	if r.Table == "" || r.Table == "main" {
		r.Table = "254"
	}
	if r.Dst != "default" && !strings.Contains(r.Dst, "/") {
		if a, err := netip.ParseAddr(r.Dst); err == nil {
			r.Dst = netip.PrefixFrom(a, a.BitLen()).String()
		}
	}
	return r
}

func (r kernelRoute) place() string {
	return fmt.Sprintf("%s table %s metric %d", r.Dst, r.Table, r.Metric)
}

func (r kernelRoute) args() string {
	s := fmt.Sprintf("%s %s", r.Type, r.Dst)
	if r.Gateway != "" {
		s += " via " + r.Gateway
	}
	if r.Dev != "" {
		s += " dev " + r.Dev
	}
	if r.Onlink {
		s += " onlink"
	}
	s += fmt.Sprintf(" table %s metric %d", r.Table, r.Metric)
	if r.Source != "" {
		s += " src " + r.Source
	}
	return s
}

// ip runs the ip program, with a script on its standard input if it has one.
func ip(ctx context.Context, script string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "ip", args...)
	cmd.Stdin = strings.NewReader(script)
	var problem bytes.Buffer
	cmd.Stderr = &problem
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(problem.String()))
	}
	return out, nil
}

func routesIn(ctx context.Context, family string, more ...string) ([]kernelRoute, error) {
	out, err := ip(ctx, "", append([]string{"-j", "-d", "-N", family, "route", "show"}, more...)...)
	if err != nil {
		// A table without routes does not exist.
		if strings.Contains(err.Error(), "does not exist") {
			return nil, nil
		}
		return nil, err
	}
	return parseRoutes(out)
}

func parseRoutes(out []byte) ([]kernelRoute, error) {
	var in []struct {
		kernelRoute
		Flags []string `json:"flags"`
	}
	if len(bytes.TrimSpace(out)) > 0 {
		if err := json.Unmarshal(out, &in); err != nil {
			return nil, err
		}
	}
	var rs []kernelRoute
	for _, r := range in {
		r.Onlink = slices.Contains(r.Flags, "onlink")
		rs = append(rs, r.normal())
	}
	return rs, nil
}

// wantedRoutes lists the routes that d asks for, for one IP version.
func wantedRoutes(ctx context.Context, c model.Config, d decision, family string) ([]kernelRoute, error) {
	var out []kernelRoute
	for _, s := range d.routes {
		for _, n := range s.networks {
			p := netip.MustParsePrefix(n)
			if p.Addr().Is4() != (family == "-4") {
				continue
			}
			for i, t := range s.tunnels {
				out = append(out, kernelRoute{Type: "unicast", Dst: n, Dev: t, Table: "254", Metric: int64(100 + i), Source: ownAddress(c, p.Addr().Is4())})
			}
			// Without a tunnel, traffic for a site must not go to the internet.
			out = append(out, kernelRoute{Type: "unreachable", Dst: n, Table: "254", Metric: lastMetric})
		}
	}
	for _, l := range model.SdwanLines(c) {
		if l.Name != d.line || model.Gateway(l).IsValid() && model.Gateway(l).Is4() != (family == "-4") {
			continue
		}
		if family == "-6" && !model.Gateway(l).IsValid() {
			continue // its addresses would not fit
		}
		rs, err := routesIn(ctx, family, "table", strconv.Itoa(render.LineTable(c, l)))
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			if r.Dst == "default" || r.Dst == "0.0.0.0/0" {
				out = append(out, kernelRoute{Type: "unicast", Dst: "default", Gateway: r.Gateway, Dev: r.Dev, Table: strconv.Itoa(DefaultTable), Metric: 100, Onlink: r.Onlink})
				break
			}
		}
	}
	for i, r := range out {
		// Two sites or two sources never want the same place.
		if slices.ContainsFunc(out[:i], func(o kernelRoute) bool { return o.place() == r.place() }) {
			return nil, fmt.Errorf("two routes to %s", r.place())
		}
	}
	return out, nil
}

// ownAddress is what the firewall itself uses towards other sites, which only
// accept the networks of this one.
func ownAddress(c model.Config, v4 bool) string {
	own, _ := model.OwnSite(c)
	for _, n := range model.Prefixes(own.Networks) {
		for _, i := range c.Interfaces {
			for _, a := range model.List(i.Addresses) {
				if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() == v4 && n.Contains(p.Addr()) {
					return p.Addr().String()
				}
			}
		}
	}
	return ""
}

// syncRoutes makes our routes and rules those that d asks for. It touches
// nothing that is right already, because a change slows down all connections
// on the fast path for a moment.
func syncRoutes(ctx context.Context, c model.Config, d decision) error {
	var errs []error
	for _, family := range []string{"-4", "-6"} {
		want, err := wantedRoutes(ctx, c, d, family)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		have, err := routesIn(ctx, family, "table", "all", "proto", protocol)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var script strings.Builder
		places := map[string]bool{}
		for _, r := range want {
			places[r.place()] = true
			if !slices.Contains(have, r) {
				fmt.Fprintf(&script, "route replace %s proto %s\n", r.args(), protocol)
			}
		}
		for _, r := range have {
			if !places[r.place()] {
				fmt.Fprintf(&script, "route del %s proto %s\n", r.args(), protocol)
			}
		}
		rules, err := syncRules(ctx, family, len(model.DefaultLines(c)) > 0)
		errs = append(errs, err)
		script.WriteString(rules)
		if script.Len() == 0 {
			continue
		}
		// One that fails, such as for a tunnel that is just being made, does
		// not hold up the others.
		_, err = ip(ctx, script.String(), family, "-force", "-batch", "-")
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func syncRules(ctx context.Context, family string, want bool) (string, error) {
	out, err := ip(ctx, "", "-j", family, "rule", "show")
	if err != nil {
		return "", err
	}
	var rules []struct{ Priority int }
	if err := json.Unmarshal(out, &rules); err != nil {
		return "", err
	}
	script := ""
	for _, r := range []struct {
		priority int
		args     string
	}{{ruleSpecific, "lookup main suppress_prefixlength 0"}, {ruleDefault, fmt.Sprintf("lookup %d", DefaultTable)}} {
		have := slices.ContainsFunc(rules, func(x struct{ Priority int }) bool { return x.Priority == r.priority })
		if want && !have {
			script += fmt.Sprintf("rule add priority %d %s\n", r.priority, r.args)
		} else if !want && have {
			script += fmt.Sprintf("rule del priority %d\n", r.priority)
		}
	}
	return script, nil
}

// endConnections forgets the connections that left over l with its address.
// They cannot go on over another line, and until they are forgotten the
// programs that use them only wait.
func endConnections(ctx context.Context, c model.Config, l api.SdwanLine) {
	for _, o := range model.SdwanLines(c) {
		if o.Name != l.Name && o.Interface == l.Interface {
			return // the address is still in use
		}
	}
	out, err := ip(ctx, "", "-j", "-4", "address", "show", "dev", l.Interface)
	if err != nil {
		return // gone, and the kernel forgets by itself
	}
	var links []struct {
		Addresses []struct{ Local string } `json:"addr_info"`
	}
	if json.Unmarshal(out, &links) != nil {
		return
	}
	for _, link := range links {
		for _, a := range link.Addresses {
			// It fails when there are none.
			_ = exec.CommandContext(ctx, "conntrack", "-D", "-f", "ipv4", "--reply-dst", a.Local).Run()
		}
	}
}
