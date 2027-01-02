// Package routes reads the routing tables: which routes are in force, where
// they come from, and which ones only wait for a better one to go.
//
// A firewall with the whole internet in BGP has about a million routes. So
// nothing here keeps them all: they are looked at one by one as the kernel
// tells them, and only those for the page that somebody asked for stay.
package routes

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// Route is a route of the kernel or of FRRouting.
type Route struct {
	Table       string
	Destination netip.Prefix
	Protocol    string
	Metric      int
	Distance    int           // -1 when not known
	Age         time.Duration // -1 when not known
	Used        bool          // otherwise it is a candidate
	Hops        []Hop

	local bool // the firewall itself has the address
}

// Hop is one way to the destination.
type Hop struct {
	Gateway   netip.Addr // not valid for a network without a router in between
	Interface string
	Active    bool
}

func (r Route) active() bool {
	for _, h := range r.Hops {
		if h.Active {
			return true
		}
	}
	return false
}

// Numbers the kernel and FRRouting give to the sources of routes.
var protocols = map[byte]string{
	2: "connected", 3: "ppp", 4: "static", 9: "ra", 11: "kernel", 16: "dhcp",
	186: "bgp", 187: "isis", 188: "ospf", 189: "rip", 190: "ripng", 196: "static", 201: "sdwan",
}

const (
	viaAttribute = 18     // RTA_VIA, a router of the other address family
	fibMatch     = 0x2000 // RTM_F_FIB_MATCH: tell the route, not only the way
	lookupTable  = 0x1000 // RTM_F_LOOKUP_TABLE: without it every IPv4 answer names the main table
)

var errCut = errors.New("the kernel sent an answer that cannot be read")

// attributes calls each with the netlink attributes in b.
func attributes(b []byte, each func(kind uint16, v []byte)) {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return
		}
		each(binary.NativeEndian.Uint16(b[2:])&0x3fff, b[4:n])
		b = b[min(len(b), (n+3)&^3):]
	}
}

func number(v []byte) int {
	if len(v) < 4 {
		return 0
	}
	return int(binary.NativeEndian.Uint32(v))
}

func address(v []byte) netip.Addr {
	a, _ := netip.AddrFromSlice(v)
	return a
}

// refusals are the routes that lead nowhere on purpose, by what they do. They
// stand where others name their interface.
var refusals = map[byte]string{unix.RTN_BLACKHOLE: "blackhole", unix.RTN_UNREACHABLE: "unreachable", unix.RTN_PROHIBIT: "prohibit"}

// tableName gives the name of a routing table. The own addresses of the main
// table have a table apart, which nobody asks for by itself. Tables that other
// programs made have a number.
func tableName(tables map[int]string, n int) string {
	if name := tables[n]; name != "" || tables == nil {
		return name
	}
	if n == unix.RT_TABLE_LOCAL {
		n = unix.RT_TABLE_MAIN
		if name := tables[n]; name != "" {
			return name
		}
	}
	return strconv.Itoa(n)
}

// parse reads a message about a route. tables names the routing tables that
// count, nil stands for all, and ports are the interfaces by their number.
func parse(b []byte, tables map[int]string, ports map[int]string) (Route, bool) {
	if len(b) < unix.SizeofRtMsg {
		return Route{}, false
	}
	family, bits, table, protocol, kind := b[0], int(b[1]), int(b[4]), b[5], b[7]
	flags := binary.NativeEndian.Uint32(b[8:])
	refuses := refusals[kind]
	if kind != unix.RTN_UNICAST && kind != unix.RTN_LOCAL && refuses == "" {
		return Route{}, false
	}
	r := Route{Distance: -1, Age: -1, local: kind == unix.RTN_LOCAL}
	var to, gateway netip.Addr
	port := 0
	hop := func(gateway netip.Addr, port int, flags uint32) {
		name := ports[port]
		if name == "" && port != 0 {
			name = "#" + strconv.Itoa(port)
		}
		r.Hops = append(r.Hops, Hop{gateway, name, flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) == 0})
	}
	router := func(kind uint16, v []byte, gateway *netip.Addr) {
		switch {
		case kind == unix.RTA_GATEWAY:
			*gateway = address(v)
		case kind == viaAttribute && len(v) > 2:
			*gateway = address(v[2:])
		}
	}
	attributes(b[unix.SizeofRtMsg:], func(kind uint16, v []byte) {
		router(kind, v, &gateway)
		switch kind {
		case unix.RTA_DST:
			to = address(v)
		case unix.RTA_OIF:
			port = number(v)
		case unix.RTA_PRIORITY:
			r.Metric = number(v)
		case unix.RTA_TABLE:
			table = number(v)
		case unix.RTA_MULTIPATH:
			for len(v) >= unix.SizeofRtNexthop {
				n := int(binary.NativeEndian.Uint16(v))
				if n < unix.SizeofRtNexthop || n > len(v) {
					return
				}
				var gateway netip.Addr
				attributes(v[unix.SizeofRtNexthop:n], func(kind uint16, v []byte) { router(kind, v, &gateway) })
				hop(gateway, number(v[4:]), uint32(v[2]))
				v = v[min(len(v), (n+3)&^3):]
			}
		}
	})
	r.Table = tableName(tables, table)
	if !to.IsValid() {
		to = netip.IPv4Unspecified()
		if family == unix.AF_INET6 {
			to = netip.IPv6Unspecified()
		}
	}
	// Every interface has a route to the addresses of its own link.
	if to.IsLinkLocalUnicast() && to.Is6() && (!r.local || tables != nil) {
		return r, false
	}
	// The same on every Linux, and no way to anywhere.
	if r.local && to.IsLoopback() && tables != nil {
		return r, false
	}
	r.Destination = netip.PrefixFrom(to, bits)
	if r.Protocol = protocols[protocol]; r.Protocol == "" {
		r.Protocol = strconv.Itoa(int(protocol))
	}
	if r.local {
		r.Protocol = "local"
	}
	if refuses != "" {
		r.Hops = []Hop{{Interface: refuses, Active: true}}
	}
	if len(r.Hops) == 0 {
		hop(gateway, port, flags)
	}
	return r, true
}

// ask sends a question about routes and gives each answer to each.
func ask(ctx context.Context, family byte, flags uint16, question []byte, each func([]byte)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	wait := unix.Timeval{Sec: 5}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &wait); err != nil {
		return err
	}
	b := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(question))
	b = append(b, question...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], unix.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|flags)
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	in := make([]byte, 256<<10)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, _, err := unix.Recvfrom(fd, in, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		for b := in[:n]; len(b) >= unix.SizeofNlMsghdr; {
			size := int(binary.NativeEndian.Uint32(b))
			if size < unix.SizeofNlMsghdr || size > len(b) {
				return errCut
			}
			data := b[unix.SizeofNlMsghdr:size]
			switch binary.NativeEndian.Uint16(b[4:]) {
			case unix.NLMSG_DONE:
				return nil
			case unix.NLMSG_ERROR:
				if e := int32(number(data)); e != 0 {
					return unix.Errno(-e)
				}
				return nil
			case unix.RTM_NEWROUTE:
				each(data)
				if flags&unix.NLM_F_DUMP == 0 {
					return nil
				}
			}
			b = b[min(len(b), (size+3)&^3):]
		}
	}
}

func portNames() (map[int]string, error) {
	is, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := map[int]string{}
	for _, i := range is {
		out[i.Index] = i.Name
	}
	return out, nil
}

// kernel gives each route of the named tables to each, in the order of the
// kernel. Routes to the same network follow each other.
func kernel(ctx context.Context, tables map[int]string, each func(Route)) error {
	ports, err := portNames()
	if err != nil {
		return fmt.Errorf("reading routes: %w", err)
	}
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		question := make([]byte, unix.SizeofRtMsg)
		question[0] = family
		c := chooser{each: each}
		err := ask(ctx, family, unix.NLM_F_DUMP, question, func(b []byte) {
			// A kernel without IPv6 answers with its IPv4 routes.
			if len(b) == 0 || b[0] != family {
				return
			}
			if r, ok := parse(b, tables, ports); ok {
				c.add(r)
			}
		})
		c.end()
		if err != nil && !(family == unix.AF_INET6 && errors.Is(err, unix.EOPNOTSUPP)) {
			return fmt.Errorf("reading routes: %w", err)
		}
	}
	return nil
}

// chooser finds out which of the routes to one network the kernel takes: the
// one with the lowest metric that has a way with a link.
type chooser struct {
	same []Route
	each func(Route)
}

func (c *chooser) add(r Route) {
	if len(c.same) > 0 && (c.same[0].Destination != r.Destination || c.same[0].Table != r.Table) {
		c.end()
	}
	c.same = append(c.same, r)
}

func (c *chooser) end() {
	best := -1
	for _, r := range c.same {
		if r.active() && (best < 0 || r.Metric < best) {
			best = r.Metric
		}
	}
	for _, r := range c.same {
		r.Used = r.active() && r.Metric == best
		c.each(r)
	}
	c.same = c.same[:0]
}

// which asks the kernel for the route to an address, in the routing table of a
// VRF or the main one. local means that the firewall has the address itself,
// and found is false when nothing leads there.
func which(ctx context.Context, to netip.Addr, vrf string, tables map[int]string) (r Route, found bool, err error) {
	ports, err := portNames()
	if err != nil {
		return r, false, err
	}
	question := make([]byte, unix.SizeofRtMsg)
	question[0], question[1] = unix.AF_INET, byte(to.BitLen())
	if to.Is6() {
		question[0] = unix.AF_INET6
	}
	binary.NativeEndian.PutUint32(question[8:], fibMatch|lookupTable)
	attribute := func(kind uint16, v []byte) {
		question = binary.NativeEndian.AppendUint16(question, uint16(4+len(v)))
		question = append(binary.NativeEndian.AppendUint16(question, kind), v...)
	}
	attribute(unix.RTA_DST, to.AsSlice())
	if vrf != "" {
		i, err := net.InterfaceByName(vrf)
		if err != nil {
			return r, false, fmt.Errorf("the VRF %s is not there yet", vrf)
		}
		attribute(unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(i.Index)))
	}
	err = ask(ctx, question[0], 0, question, func(b []byte) {
		if r, found = parse(b, nil, ports); found && !r.local {
			r.Table = tableName(tables, tableOf(b))
			r.Used = true
		}
	})
	if errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ESRCH) {
		return r, false, nil
	}
	return r, found && err == nil, err
}

func tableOf(b []byte) int {
	n := int(b[4])
	attributes(b[unix.SizeofRtMsg:], func(kind uint16, v []byte) {
		if kind == unix.RTA_TABLE {
			n = number(v)
		}
	})
	return n
}
