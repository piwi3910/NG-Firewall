// Package carrier keeps the interfaces up that carry one version of the
// internet protocol over the other to a provider: IPv6 over IPv4 with 6rd (RFC
// 5969), and IPv4 over IPv6 with DS-Lite (RFC 6333), MAP-E (RFC 7597) and MAP-T
// (RFC 7599). Their addresses follow from those that the provider gives the
// connection below, and Linux does not keep up with those by itself.
package carrier

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	tick = 5 * time.Second
	// lookup is how often the name of the far end is asked for again.
	lookup = 10 * time.Minute
	// inside is the address every customer has in a DS-Lite tunnel.
	inside = "192.0.0.2/29"
	// metric lets every other way to the internet go first.
	metric = "2048"
	// table has the rules that keep to the ports of this customer.
	table = "ngfw_carrier"
	unit  = "kvguard-map-t.service"
)

// Manager runs the interfaces of the running configuration.
type Manager struct {
	Config func() model.Config

	run      func(ctx context.Context, input, name string, args ...string) ([]byte, error)
	resolve  func(ctx context.Context, name string) ([]netip.Addr, error)
	services bool   // manage systemd units
	file     string // of the translator

	links map[string]*link

	mu       sync.Mutex
	problems map[string]string // by interface
}

// Problems tells why interfaces do not work. It is safe for use by other
// goroutines.
func (m *Manager) Problems() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.problems)
}

// link is one interface that we made.
type link struct {
	kind   api.InterfaceType
	far    string // what remote was found for
	remote netip.Addr
	asked  time.Time
	last   string // error that was reported

	own    netip.Addr   // IPv6 address of a MAP customer
	on     string       // interface that has it
	gave   []insideAddr // addresses of inside interfaces, with 6rd
	prefix netip.Prefix // of 6rd
	conf   string       // of the translator
}

type insideAddr struct {
	iface string
	addr  netip.Prefix
}

// New returns a manager for the configuration that config gives.
// file is where the settings of the translator for MAP-T go.
func New(config func() model.Config, services bool, file string) *Manager {
	return &Manager{Config: config, services: services, run: run, file: file, links: map[string]*link{},
		resolve: func(ctx context.Context, name string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip6", name)
		}}
}

func run(ctx context.Context, input, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), ctx.Err())
	}
	if e, ok := err.(*exec.ExitError); ok {
		return nil, fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), strings.TrimSpace(string(e.Stderr)))
	}
	return out, err
}

func (m *Manager) ip(ctx context.Context, args string) ([]byte, error) {
	return m.run(ctx, "", "ip", strings.Fields(args)...)
}

// all runs commands of ip until one fails.
func (m *Manager) all(ctx context.Context, commands ...string) error {
	for _, c := range commands {
		if _, err := m.ip(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

// Run works until ctx ends. The interfaces stay when only this program stops.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		m.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) step(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c := m.Config()
	for name, l := range m.links {
		if i, ok := model.FindInterface(c, name); !ok || i.Type != l.kind || model.InterfaceOff(c, name) {
			m.remove(ctx, name, l)
			delete(m.links, name)
		}
	}
	problems := map[string]string{}
	for _, i := range c.Interfaces {
		if !model.ByCarrier(i.Type) || model.InterfaceOff(c, i.Name) {
			continue
		}
		l := m.links[i.Name]
		if l == nil {
			l = &link{kind: i.Type}
			m.links[i.Name] = l
		}
		var err error
		switch i.Type {
		case api.InterfaceTypeN6rd:
			err = m.sixRd(ctx, c, i, l)
		case api.InterfaceTypeMapT:
			err = m.mapT(ctx, i, l)
		default:
			err = m.fourInSix(ctx, i, l)
		}
		text := ""
		if err != nil {
			text = err.Error()
		}
		if text != "" && text != l.last {
			slog.Warn("a connection over the other internet protocol does not work", "interface", i.Name, "error", text)
		}
		l.last = text
		if text != "" {
			problems[i.Name] = text
		}
	}
	m.mu.Lock()
	m.problems = problems
	m.mu.Unlock()
}

func (m *Manager) remove(ctx context.Context, name string, l *link) {
	try := func(command string) {
		if _, err := m.ip(ctx, command); err != nil {
			slog.Debug("removing an interface", "interface", name, "error", err)
		}
	}
	if l.kind == api.InterfaceTypeMapT && m.services {
		// The translator runs in circles without its interface.
		_, _ = m.run(ctx, "", "systemctl", "stop", unit)
	}
	try("link del " + name)
	for _, a := range l.gave {
		try(fmt.Sprintf("-6 address del %s dev %s", a.addr, a.iface))
	}
	if l.prefix.IsValid() {
		try(fmt.Sprintf("-6 route del unreachable %s metric %s", l.prefix, metric))
	}
	m.disown(ctx, l)
	if l.kind == api.InterfaceTypeMapE || l.kind == api.InterfaceTypeMapT {
		_, _ = m.run(ctx, "", "nft", "delete", "table", "ip", table)
	}
	if l.kind == api.InterfaceTypeMapT {
		_ = os.Remove(m.file)
	}
}

// disown removes the address of a MAP customer from the connection below.
func (m *Manager) disown(ctx context.Context, l *link) {
	if l.on != "" {
		_, _ = m.ip(ctx, fmt.Sprintf("-6 address del %s/128 dev %s", l.own, l.on))
		l.on = ""
	}
}

type ends struct {
	remote, local netip.Addr
	mtu           int
}

// fourInSix keeps a DS-Lite or MAP-E tunnel.
func (m *Manager) fourInSix(ctx context.Context, i api.Interface, l *link) error {
	if err := m.find(ctx, l, model.Str(model.TunnelOf(i).Remote)); err != nil {
		return err
	}
	want, dev, err := m.want(ctx, i, l.remote, 40)
	if err != nil {
		return err
	}
	address, rules := inside, ""
	if i.Type == api.InterfaceTypeMapE {
		a, err := m.mapping(ctx, i)
		if err != nil {
			return err
		}
		if err := m.own(ctx, l, a.IPv6, dev); err != nil {
			return err
		}
		want.local, address, rules = a.IPv6, a.IPv4.String()+"/32", portRules(i.Name, a)
	}
	have, there, err := m.current(ctx, i.Name, "ip6tnl")
	if err != nil {
		return err
	}
	if !there || have != want {
		verb := "change"
		if !there {
			verb = "add"
		}
		if err := m.all(ctx,
			fmt.Sprintf("-6 tunnel %s %s mode ipip6 remote %s local %s encaplimit none ttl 64", verb, i.Name, want.remote, want.local),
			fmt.Sprintf("link set %s mtu %d up", i.Name, want.mtu)); err != nil {
			return err
		}
		slog.Info("IPv4 goes over the IPv6 of the provider", "interface", i.Name, "remote", want.remote, "local", want.local)
	}
	if rules != "" {
		if err := m.rules(ctx, rules); err != nil {
			return err
		}
	}
	return m.fourAddress(ctx, i.Name, address)
}

// fourAddress gives an interface its IPv4 address and the way to the internet.
func (m *Manager) fourAddress(ctx context.Context, name, address string) error {
	have, err := m.addresses(ctx, "-4", name)
	if err != nil {
		return err
	}
	for _, a := range have {
		if a.String() != address {
			if _, err := m.ip(ctx, fmt.Sprintf("-4 address del %s dev %s", a, name)); err != nil {
				return err
			}
		}
	}
	// These change nothing when they are there already.
	return m.all(ctx, fmt.Sprintf("-4 address replace %s dev %s", address, name),
		fmt.Sprintf("-4 route replace default dev %s metric %s", name, metric))
}

// mapping works out what belongs to this customer from an address that the
// provider gave.
func (m *Manager) mapping(ctx context.Context, i api.Interface) (model.Mapping, error) {
	all, err := m.addresses(ctx, "-6", "")
	if err != nil {
		return model.Mapping{}, err
	}
	for _, a := range all {
		// Our own address from before says nothing about today.
		if x, ok := model.Map(i, a.Addr()); ok && x.IPv6 != a.Addr() {
			return x, nil
		}
	}
	return model.Mapping{}, fmt.Errorf("no address of this firewall is in %s, the network of the provider's rule", model.Str(model.ProviderRule(i).Ipv6Prefix))
}

// own puts the address of a MAP customer on the connection below, so that it
// is reachable also when that is one network with the provider. It is marked
// as old, so nothing else uses it.
func (m *Manager) own(ctx context.Context, l *link, a netip.Addr, dev string) error {
	if l.on != "" && (l.own != a || l.on != dev) {
		m.disown(ctx, l)
	}
	_, err := m.ip(ctx, fmt.Sprintf("-6 address replace %s/128 dev %s preferred_lft 0 nodad", a, dev))
	if err == nil {
		l.own, l.on = a, dev
	}
	return err
}

// portRules spreads connections over the ports that belong to this customer.
func portRules(name string, a model.Mapping) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	p("table ip %s", table)
	p("delete table ip %s", table)
	p("table ip %s {", table)
	p("  chain postrouting {")
	p("    type nat hook postrouting priority srcnat - 5; policy accept;")
	if len(a.Ports) == 0 {
		p("    oifname %q snat to %s", name, a.IPv4)
		p("  }\n}")
		return b.String()
	}
	var sets []string
	for n := range a.Ports {
		sets = append(sets, fmt.Sprintf("%d : goto ports%d", n, n))
	}
	p("    oifname %q numgen random mod %d vmap { %s }", name, len(sets), strings.Join(sets, ", "))
	p("  }")
	for n, r := range a.Ports {
		p("  chain ports%d {", n)
		p("    meta l4proto { tcp, udp, icmp } snat to %s:%d-%d", a.IPv4, r[0], r[1])
		p("    drop") // without ports the address cannot be shared
		p("  }")
	}
	p("}")
	return b.String()
}

// rules loads the rules when they are missing or others.
func (m *Manager) rules(ctx context.Context, rules string) error {
	// An empty chain says which rules are loaded, also after a restart.
	mark := fmt.Sprintf("version_%x", sum(rules))
	if out, err := m.run(ctx, "", "nft", "list", "table", "ip", table); err == nil && strings.Contains(string(out), mark) {
		return nil
	}
	rules = strings.TrimSuffix(rules, "}\n") + "  chain " + mark + " { }\n}\n"
	_, err := m.run(ctx, rules, "nft", "-f", "-")
	return err
}

func sum(s string) uint64 {
	h := uint64(14695981039346656037)
	for _, c := range []byte(s) {
		h = (h ^ uint64(c)) * 1099511628211
	}
	return h
}

// mapT keeps the interface of the translator for MAP-T.
func (m *Manager) mapT(ctx context.Context, i api.Interface, l *link) error {
	far, err := netip.ParsePrefix(model.Str(model.TunnelOf(i).Remote))
	if err != nil {
		return err
	}
	want, _, err := m.want(ctx, i, far.Addr().Next(), 28)
	if err != nil {
		return err
	}
	a, err := m.mapping(ctx, i)
	if err != nil {
		return err
	}
	if _, err := m.ip(ctx, "link show dev "+i.Name); err != nil {
		if err := m.all(ctx, "tuntap add dev "+i.Name+" mode tun"); err != nil {
			return err
		}
	}
	if err := m.all(ctx, fmt.Sprintf("link set %s mtu %d up", i.Name, want.mtu)); err != nil {
		return err
	}
	conf := fmt.Sprintf("tun-device %s\nipv4-addr 192.0.0.6\nipv6-addr %s\nprefix %s\nmap %s %s\n", i.Name, model.Nat64Host.Next(), far, a.IPv4, a.IPv6)
	if l.own != a.IPv6 && l.own.IsValid() {
		_, _ = m.ip(ctx, fmt.Sprintf("-6 route del %s/128 dev %s", l.own, i.Name))
	}
	l.own = a.IPv6
	if conf != l.conf {
		if err := os.WriteFile(m.file, []byte(conf), 0o600); err != nil {
			return err
		}
		if m.services {
			if _, err := m.run(ctx, "", "systemctl", "restart", unit); err != nil {
				return err
			}
		}
		l.conf = conf
		slog.Info("IPv4 is translated for the IPv6 of the provider", "interface", i.Name, "address", a.IPv4, "as", a.IPv6)
	}
	if err := m.rules(ctx, portRules(i.Name, a)); err != nil {
		return err
	}
	if err := m.all(ctx, fmt.Sprintf("-6 route replace %s/128 dev %s", a.IPv6, i.Name)); err != nil {
		return err
	}
	return m.fourAddress(ctx, i.Name, a.IPv4.String()+"/32")
}

// sixRd keeps a 6rd tunnel, and gives inside interfaces a part of its prefix.
func (m *Manager) sixRd(ctx context.Context, c model.Config, i api.Interface, l *link) error {
	remote, err := netip.ParseAddr(model.Str(model.TunnelOf(i).Remote))
	if err != nil {
		return err
	}
	want, _, err := m.want(ctx, i, remote, 20)
	if err != nil {
		return err
	}
	prefix, ok := model.SixRdPrefix(i, want.local)
	if !ok {
		return fmt.Errorf("the address %s of this firewall is not in %s, the IPv4 network of the provider's rule", want.local, model.Str(model.ProviderRule(i).Ipv4Prefix))
	}
	have, there, err := m.current(ctx, i.Name, "sit")
	if err != nil {
		return err
	}
	want.remote = netip.Addr{} // it also takes packets of other customers
	if !there || have != want || l.prefix != prefix {
		if there {
			if err := m.all(ctx, "link del "+i.Name); err != nil {
				return err
			}
		}
		r := model.ProviderRule(i)
		relay := ""
		if v4 := model.Str(r.Ipv4Prefix); v4 != "" {
			relay = " 6rd-relay_prefix " + v4
		}
		if err := m.all(ctx,
			fmt.Sprintf("tunnel add %s mode sit local %s ttl 64", i.Name, want.local),
			fmt.Sprintf("tunnel 6rd dev %s 6rd-prefix %s%s", i.Name, *r.Ipv6Prefix, relay),
			fmt.Sprintf("link set %s mtu %d up", i.Name, want.mtu)); err != nil {
			return err
		}
		if l.prefix.IsValid() && l.prefix != prefix {
			_, _ = m.ip(ctx, fmt.Sprintf("-6 route del unreachable %s metric %s", l.prefix, metric))
		}
		l.prefix = prefix
		slog.Info("IPv6 goes over the IPv4 of the provider", "interface", i.Name, "prefix", prefix)
	}
	if err := m.all(ctx,
		fmt.Sprintf("-6 route replace %s dev %s metric %s", *model.ProviderRule(i).Ipv6Prefix, i.Name, metric),
		// Unused parts of our prefix would go round in circles.
		fmt.Sprintf("-6 route replace unreachable %s metric %s", prefix, metric),
		fmt.Sprintf("-6 route replace default via ::%s dev %s metric %s", remote, i.Name, metric)); err != nil {
		return err
	}

	var give []insideAddr
	ids := model.PrefixIDs(c)
	for _, x := range c.Interfaces {
		if model.Str(x.PrefixFrom) == i.Name {
			b := prefix.Addr().As16()
			id := ids[x.Name]
			b[6], b[7] = b[6]|byte(id>>8), b[7]|byte(id)
			b[15] = 1
			give = append(give, insideAddr{x.Name, netip.PrefixFrom(netip.AddrFrom16(b), 64)})
		}
	}
	for _, a := range l.gave {
		if !slices.Contains(give, a) {
			_, _ = m.ip(ctx, fmt.Sprintf("-6 address del %s dev %s", a.addr, a.iface))
		}
	}
	l.gave = give
	var failed error
	for _, a := range give {
		if err := m.all(ctx, fmt.Sprintf("-6 address replace %s dev %s", a.addr, a.iface)); err != nil {
			failed = err // the others can work
		}
	}
	return failed
}

// find looks up the far end. An address that worked stays when a later
// question gets no answer.
func (m *Manager) find(ctx context.Context, l *link, far string) error {
	if a, err := netip.ParseAddr(far); err == nil {
		l.far, l.remote = far, a
		return nil
	}
	if far == l.far && l.remote.IsValid() && time.Since(l.asked) < lookup {
		return nil
	}
	as, err := m.resolve(ctx, far)
	if err == nil && len(as) > 0 {
		slices.SortFunc(as, netip.Addr.Compare)
		l.asked = time.Now()
		if far != l.far || !slices.Contains(as, l.remote) {
			l.remote = as[0]
		}
		l.far = far
		return nil
	}
	if far == l.far && l.remote.IsValid() {
		return nil
	}
	return fmt.Errorf("the name %s has no IPv6 address, or the DNS service does not answer", far)
}

// want asks the kernel which address and interface lead to the far end.
// headers is what the tunnel adds to each packet.
func (m *Manager) want(ctx context.Context, i api.Interface, remote netip.Addr, headers int) (ends, string, error) {
	family := "-6"
	if remote.Is4() {
		family = "-4"
	}
	out, err := m.ip(ctx, fmt.Sprintf("-j %s route get %s", family, remote))
	if err != nil {
		return ends{}, "", fmt.Errorf("there is no way to %s: %w", remote, err)
	}
	var rs []struct{ Prefsrc, Dev, Type string }
	if err := json.Unmarshal(out, &rs); err != nil || len(rs) == 0 || rs[0].Dev == "" || rs[0].Dev == i.Name || rs[0].Type == "unreachable" {
		return ends{}, "", fmt.Errorf("there is no way to %s", remote)
	}
	e := ends{remote: remote, mtu: 1500 - headers}
	if l := model.Str(model.TunnelOf(i).Local); l != "" {
		e.local, _ = netip.ParseAddr(l)
	} else {
		e.local, _ = netip.ParseAddr(rs[0].Prefsrc)
	}
	if !e.local.IsValid() || e.local.IsLinkLocalUnicast() {
		return ends{}, "", fmt.Errorf("this firewall has no address from the provider yet")
	}
	if i.Mtu != nil {
		e.mtu = *i.Mtu
		return e, rs[0].Dev, nil
	}
	var ls []struct{ Mtu int }
	if out, err := m.ip(ctx, "-j link show dev "+rs[0].Dev); err == nil && json.Unmarshal(out, &ls) == nil && len(ls) > 0 && ls[0].Mtu > 0 {
		e.mtu = max(ls[0].Mtu-headers, 1280)
	}
	return e, rs[0].Dev, nil
}

// current asks for a tunnel that is there already.
func (m *Manager) current(ctx context.Context, name, kind string) (ends, bool, error) {
	out, err := m.ip(ctx, "-j -d link show type "+kind)
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return ends{}, false, err
	}
	var ls []struct {
		Ifname   string
		Mtu      int
		Flags    []string
		Linkinfo struct {
			Data struct{ Remote, Local string } `json:"info_data"`
		}
	}
	if err := json.Unmarshal(out, &ls); err != nil {
		return ends{}, false, fmt.Errorf("cannot read the tunnels: %w", err)
	}
	for _, l := range ls {
		if l.Ifname != name {
			continue
		}
		e := ends{}
		if slices.Contains(l.Flags, "UP") { // else it is set up again
			e.mtu = l.Mtu
			e.remote, _ = netip.ParseAddr(l.Linkinfo.Data.Remote)
			e.local, _ = netip.ParseAddr(l.Linkinfo.Data.Local)
		}
		return e, true, nil
	}
	return ends{}, false, nil
}

// addresses lists the global addresses of an interface, or of all.
func (m *Manager) addresses(ctx context.Context, family, dev string) ([]netip.Prefix, error) {
	command := "-j " + family + " address show scope global"
	if dev != "" {
		command = "-j " + family + " address show dev " + dev
	}
	out, err := m.ip(ctx, command)
	if err != nil {
		return nil, err
	}
	var ls []struct {
		Info []struct {
			Local      string
			Prefixlen  int
			Deprecated bool
		} `json:"addr_info"`
	}
	if len(strings.TrimSpace(string(out))) > 0 {
		if err := json.Unmarshal(out, &ls); err != nil {
			return nil, fmt.Errorf("cannot read the addresses: %w", err)
		}
	}
	var good, old []netip.Prefix
	for _, l := range ls {
		for _, a := range l.Info {
			x, err := netip.ParseAddr(a.Local)
			if err != nil {
				continue
			}
			if p := netip.PrefixFrom(x, a.Prefixlen); a.Deprecated {
				old = append(old, p)
			} else {
				good = append(good, p)
			}
		}
	}
	return append(good, old...), nil
}
