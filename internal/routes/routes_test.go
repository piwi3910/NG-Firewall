package routes

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func attribute(kind uint16, v []byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(v)))
	b = append(binary.NativeEndian.AppendUint16(b, kind), v...)
	return append(b, make([]byte, (4-len(b)%4)%4)...)
}

func word(n int) []byte { return binary.NativeEndian.AppendUint32(nil, uint32(n)) }

// message is a route as the kernel tells it.
func message(family, bits, table, protocol, kind byte, flags uint32, more ...[]byte) []byte {
	b := []byte{family, bits, 0, 0, table, protocol, 0, kind}
	b = binary.NativeEndian.AppendUint32(b, flags)
	return append(b, slices.Concat(more...)...)
}

func to(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func TestParse(t *testing.T) {
	hop := func(port int, flags byte, more []byte) []byte {
		b := binary.NativeEndian.AppendUint16(nil, uint16(8+len(more)))
		return append(append(append(b, flags, 0), word(port)...), more...)
	}
	via := attribute(viaAttribute, append(binary.NativeEndian.AppendUint16(nil, unix.AF_INET6), to("fe80::1")...))
	tables, ports := map[int]string{254: "main", 10007: "red"}, map[int]string{1: "wan0", 2: "e0", 3: "e1"}
	for name, x := range map[string]struct {
		in   []byte
		want string
	}{
		"default":   {message(unix.AF_INET, 0, 254, 4, 1, 0, attribute(unix.RTA_GATEWAY, to("203.0.113.1")), attribute(unix.RTA_OIF, word(1))), "main 0.0.0.0/0 static 0 203.0.113.1 wan0 true"},
		"default 6": {message(unix.AF_INET6, 0, 254, 9, 1, 0, attribute(unix.RTA_OIF, word(1)), attribute(unix.RTA_PRIORITY, word(1024))), "main ::/0 ra 1024  wan0 true"},
		"several": {message(unix.AF_INET, 16, 254, 186, 1, 0, attribute(unix.RTA_DST, to("10.2.0.0")), attribute(unix.RTA_PRIORITY, word(20)),
			attribute(unix.RTA_MULTIPATH, append(hop(2, unix.RTNH_F_LINKDOWN, attribute(unix.RTA_GATEWAY, to("10.0.12.2"))), hop(3, 0, via)...))), "main 10.2.0.0/16 bgp 20 10.0.12.2 e0 false fe80::1 e1 true"},
		"vrf":          {message(unix.AF_INET, 32, 0, 188, 1, 0, attribute(unix.RTA_DST, to("10.3.0.1")), attribute(unix.RTA_TABLE, word(10007)), attribute(unix.RTA_OIF, word(9))), "red 10.3.0.1/32 ospf 0  #9 true"},
		"own address":  {message(unix.AF_INET, 32, 254, 2, 2, 0, attribute(unix.RTA_DST, to("10.0.12.1")), attribute(unix.RTA_OIF, word(2))), "main 10.0.12.1/32 local 0  e0 true"},
		"own table":    {message(unix.AF_INET, 32, 255, 2, 2, 0, attribute(unix.RTA_DST, to("10.0.12.1")), attribute(unix.RTA_OIF, word(2))), "main 10.0.12.1/32 local 0  e0 true"},
		"loopback":     {message(unix.AF_INET, 8, 255, 2, 2, 0, attribute(unix.RTA_DST, to("127.0.0.0"))), ""},
		"broadcast":    {message(unix.AF_INET, 32, 255, 2, 3, 0, attribute(unix.RTA_DST, to("10.0.12.255"))), ""},
		"other table":  {message(unix.AF_INET, 32, 52, 4, 1, 0, attribute(unix.RTA_DST, to("100.64.0.9")), attribute(unix.RTA_OIF, word(3))), "52 100.64.0.9/32 static 0  e1 true"},
		"blackhole":    {message(unix.AF_INET, 8, 254, 196, 6, 0, attribute(unix.RTA_DST, to("10.0.0.0"))), "main 10.0.0.0/8 static 0  blackhole true"},
		"link local":   {message(unix.AF_INET6, 64, 254, 2, 1, 0, attribute(unix.RTA_DST, to("fe80::"))), ""},
		"cut":          {[]byte{2, 0, 0}, ""},
		"wrong length": {message(unix.AF_INET, 0, 254, 4, 1, 0, []byte{200, 0, 5, 0}), "main 0.0.0.0/0 static 0   true"},
	} {
		got := ""
		if r, ok := parse(x.in, tables, ports); ok {
			got = fmt.Sprint(r.Table, " ", r.Destination, " ", r.Protocol, " ", r.Metric)
			for _, h := range r.Hops {
				got += fmt.Sprint(" ", gateway(h), " ", h.Interface, " ", h.Active)
			}
		}
		if got != x.want {
			t.Errorf("%s: got %q, want %q", name, got, x.want)
		}
	}
}

func route(table, to, protocol string, metric int, up bool) Route {
	return Route{Table: table, Destination: netip.MustParsePrefix(to), Protocol: protocol, Metric: metric, Distance: -1, Age: -1, Hops: []Hop{{Interface: "e0", Active: up}}}
}

// What the kernel takes: the lowest metric that has a link.
func TestChoose(t *testing.T) {
	var got []string
	c := chooser{each: func(r Route) { got = append(got, r.Protocol+" "+state(r)) }}
	for _, r := range []Route{
		route("main", "0.0.0.0/0", "static", 10, false), route("main", "0.0.0.0/0", "dhcp", 100, true), route("main", "0.0.0.0/0", "ppp", 200, true),
		route("red", "0.0.0.0/0", "bgp", 300, true), route("red", "10.0.0.0/8", "ospf", 0, false),
	} {
		c.add(r)
	}
	c.end()
	if want := []string{"static down", "dhcp used", "ppp candidate", "bgp used", "ospf down"}; !slices.Equal(got, want) {
		t.Error(got)
	}
}

// The answer is from two FRRouting 8.4 that talk BGP and OSPF, where static
// routes and the own network are better than some of what they learn.
func TestFRR(t *testing.T) {
	b, err := os.ReadFile("testdata/rib.json")
	if err != nil {
		t.Fatal(err)
	}
	// Version 10 puts the routes under the name of the VRF.
	for version, answer := range map[string]string{"8": string(b) + "{}\n", "10": `{"default":` + string(b) + `,"red":{}}` + "\n{}\n"} {
		t.Run(version, func(t *testing.T) {
			d, err := readKnown(strings.NewReader(answer))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range d.candidates {
				got = append(got, fmt.Sprint(r.Destination, " ", r.Protocol, " ", r.Distance, "/", r.Metric, " ", state(r)))
			}
			slices.Sort(got)
			if want := []string{"10.0.12.0/24 bgp 20/0 down", "10.0.12.0/24 ospf 110/10 candidate", "10.91.0.0/16 ospf 110/20 candidate", "10.92.0.0/16 bgp 20/0 candidate", "10.92.0.0/16 ospf 110/20 candidate"}; !slices.Equal(got, want) {
				t.Error(got)
			}
			r := route("main", "10.91.0.0/16", "bgp", 20, true)
			r.Used = true
			if d.fill(&r); r.Distance != 20 || r.Metric != 0 || r.Age <= 0 {
				t.Errorf("%+v", r)
			}
			r = route("main", "10.92.0.0/16", "static", 500, true)
			r.Used = true
			if d.fill(&r); r.Distance != -1 || r.Metric != 500 {
				t.Errorf("a static route got what belongs to BGP: %+v", r)
			}
		})
	}
}

func TestUptime(t *testing.T) {
	for s, want := range map[string]time.Duration{"00:12:59": 12*time.Minute + 59*time.Second, "1d02h03m": 26*time.Hour + 3*time.Minute, "3w4d05h": 25*24*time.Hour + 5*time.Hour, "never": -1, "": 0, "1:x:2": -1} {
		if got := uptime(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

// Only names and networks go into commands of FRRouting.
func TestCommands(t *testing.T) {
	var got []string
	show := Show(func(_ context.Context, c ...string) ([]byte, error) { got = c; return []byte("{}"), nil })
	show.of(t.Context(), []Route{route("main", "10.0.0.0/8", "bgp", 0, true), route("main", "10.0.0.0/8", "static", 9, true), route("red", "2001:db8::/32", "bgp", 0, true), route("198.51.100.1", "0.0.0.0/0", "static", 0, true)}, []string{"red"})
	if want := []string{"show ip route 10.0.0.0/8 json", "show ipv6 route vrf red 2001:db8::/32 json"}; !slices.Equal(got, want) {
		t.Error(got)
	}
}

func TestList(t *testing.T) {
	all := []Route{
		route("red", "10.9.0.0/16", "bgp", 5, true), route("main", "10.20.0.0/16", "bgp", 7, true), route("main", "0.0.0.0/0", "static", 0, true),
		route("main", "10.3.0.0/16", "ospf", 30, true), route("main", "2001:db8::/32", "bgp", 1, true), route("main", "10.3.0.0/16", "bgp", 2, true),
	}
	for i := range all {
		all[i].Used = i != 3
	}
	all[0].Age, all[1].Age = time.Hour, time.Minute
	for _, x := range []struct {
		q     Query
		want  string
		total int
	}{
		{Query{}, "0.0.0.0/0 10.3.0.0/16 10.3.0.0/16 10.20.0.0/16 2001:db8::/32 10.9.0.0/16", 6},
		{Query{Limit: 2, Offset: 3}, "10.20.0.0/16 2001:db8::/32", 6},
		{Query{Limit: 2, Offset: 30}, "", 6},
		{Query{Table: "red"}, "10.9.0.0/16", 1},
		{Query{Search: "destination:10.0.0.0/8 protocol:bgp"}, "10.3.0.0/16 10.20.0.0/16 10.9.0.0/16", 3},
		{Query{Search: "state:candidate"}, "10.3.0.0/16", 1},
		{Query{Search: "family:ipv6 or table:red"}, "2001:db8::/32 10.9.0.0/16", 2},
		{Query{Search: "10.20"}, "10.20.0.0/16", 1},
		{Query{Sort: "-metric", Limit: 2}, "10.3.0.0/16 10.20.0.0/16", 6},
		{Query{Sort: "age", Limit: 3}, "10.20.0.0/16 10.9.0.0/16 0.0.0.0/0", 6},
		{Query{Sort: "-age", Limit: 3}, "10.9.0.0/16 10.20.0.0/16 0.0.0.0/0", 6},
	} {
		if x.q.Limit == 0 {
			x.q.Limit = 100
		}
		l := newList(x.q)
		for _, r := range all {
			l.add(r)
		}
		var got []string
		for _, r := range l.page() {
			got = append(got, r.Destination.String())
		}
		if s := strings.Join(got, " "); s != x.want || l.total != x.total {
			t.Errorf("%+v: %d %s", x.q, l.total, s)
		}
		if l.tables["main"] != 5 || l.tables["red"] != 1 {
			t.Errorf("tables %v", l.tables)
		}
	}
}

// A long table gives the same page as sorting all of it.
func TestLongList(t *testing.T) {
	var all []Route
	for i := range 30_000 {
		n := i * 7919 % 30_000
		r := route("main", fmt.Sprintf("10.%d.%d.0/24", n>>8, n&255), "bgp", n%97, true)
		all = append(all, r)
	}
	for _, sort := range []string{"", "-destination", "metric", "-metric"} {
		l := newList(Query{Sort: sort, Offset: 200, Limit: 50})
		for _, r := range all {
			l.add(r)
		}
		whole := slices.Clone(all)
		slices.SortStableFunc(whole, l.by)
		page := l.page()
		for i, r := range page {
			if r.Destination != whole[200+i].Destination {
				t.Fatalf("%q: %d is %s, not %s", sort, i, r.Destination, whole[200+i].Destination)
			}
		}
		if len(page) != 50 || l.total != len(all) {
			t.Errorf("%q: %d of %d", sort, len(page), l.total)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(message(unix.AF_INET, 16, 254, 186, 1, 0, attribute(unix.RTA_MULTIPATH, []byte{8, 0, 0, 0, 1, 0, 0, 0})))
	f.Fuzz(func(t *testing.T, b []byte) { parse(b, nil, nil) })
}
