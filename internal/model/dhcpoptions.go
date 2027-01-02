package model

import (
	_ "embed"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

//go:embed dhcpoptions.txt
var dhcpOptionTable string

// The words that stand for this firewall, and for nothing, in the settings of a DHCP server.
const (
	ThisFirewall = "firewall"
	NoGateway    = "none"
)

// KnownDhcpOptions lists the options of dhcpoptions.txt.
var KnownDhcpOptions = sync.OnceValue(func() []api.KnownDhcpOption {
	var out []api.KnownDhcpOption
	for line := range strings.Lines(dhcpOptionTable) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "|")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		k := api.KnownDhcpOption{Name: f[0], Kind: f[3], Title: f[4], Category: api.KnownDhcpOptionCategory(f[5])}
		if n, err := strconv.Atoi(f[1]); err == nil {
			k.Code = &n
		}
		if n, err := strconv.Atoi(f[2]); err == nil {
			k.CodeIpv6 = &n
		}
		if f[6] != "" {
			k.Example = &f[6]
		}
		out = append(out, k)
	}
	return out
})

// dhcpOption is what the code of an option in the configuration stands for.
type dhcpOption struct {
	v4, v6 int // zero: not in this protocol
	kind   string
	named  bool
}

func dhcpOptionOf(code string) (dhcpOption, bool) {
	number := func(s string, most int) int {
		if n, err := strconv.Atoi(s); err == nil && strconv.Itoa(n) == s && n > 0 && n <= most {
			return n
		}
		return 0
	}
	if s, six := strings.CutPrefix(code, "v6-"); six {
		n := number(s, 65535)
		return dhcpOption{v6: n}, n > 0
	}
	n := number(code, 254)
	for _, k := range KnownDhcpOptions() {
		if k.Name != code && (n == 0 || k.Code == nil || *k.Code != n || k.Kind == "unifi") {
			continue
		}
		o := dhcpOption{kind: k.Kind, named: n == 0}
		if k.Code != nil {
			o.v4 = *k.Code
		}
		if k.CodeIpv6 != nil && o.named { // a number only means DHCPv4
			o.v6 = *k.CodeIpv6
		}
		return o, true
	}
	return dhcpOption{v4: n}, n > 0
}

// HasDhcpOption reports whether options has the DHCPv4 option with a number, also under its name.
func HasDhcpOption(options *[]api.DhcpOption, code int) bool {
	return slices.ContainsFunc(List(options), func(o api.DhcpOption) bool {
		x, ok := dhcpOptionOf(o.Code)
		return ok && x.v4 == code
	})
}

// HasDhcpOption6 is the same for DHCPv6.
func HasDhcpOption6(options *[]api.DhcpOption, code int) bool {
	return slices.ContainsFunc(List(options), func(o api.DhcpOption) bool {
		x, ok := dhcpOptionOf(o.Code)
		return ok && x.v6 == code
	})
}

// DhcpValue is what dnsmasq sends for an option.
type DhcpValue struct {
	Code  int
	Six   bool
	Value string // empty: do not send the option
	Force bool
}

// DhcpNetwork says what "firewall" stands for, and which gateway devices get. Zero addresses are missing.
type DhcpNetwork struct {
	Own, Gateway netip.Addr
	Zone         string // the time zone
}

// NetworkOfDhcp collects that for one server.
func NetworkOfDhcp(c Config, d api.DhcpServer) DhcpNetwork {
	n := DhcpNetwork{Zone: Location(c).String()}
	i, _ := FindInterface(c, d.Interface)
	if start, err := netip.ParseAddr(d.Start); err == nil {
		if p, ok := DHCPNetwork(i, start); ok {
			n.Own = p.Addr()
		}
	}
	switch g := Str(d.Gateway); g {
	case "", ThisFirewall:
		n.Gateway = n.Own
	case NoGateway:
	default:
		n.Gateway, _ = netip.ParseAddr(g)
	}
	return n
}

// Hands replaces the word for this firewall by its addresses, and splits the list.
// dnsmasq takes [::] for the address of the interface.
func (n DhcpNetwork) Hands(l []string) (v4, v6 []string) {
	for _, s := range l {
		if s == ThisFirewall {
			if n.Own.IsValid() {
				v4 = append(v4, n.Own.String())
			}
			v6 = append(v6, "[::]")
		} else if strings.Contains(s, ":") {
			v6 = append(v6, "["+s+"]")
		} else {
			v4 = append(v4, s)
		}
	}
	return v4, v6
}

const unsafeInDhcp = "\"\\#"

// plainText reports whether s can stand in a file of dnsmasq.
func plainText(s string) bool {
	return !strings.ContainsAny(s, unsafeInDhcp) && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// Values encodes an option for dnsmasq. The error says what is wrong with the value.
func (n DhcpNetwork) Values(o api.DhcpOption) ([]DhcpValue, error) {
	x, ok := dhcpOptionOf(o.Code)
	if !ok {
		return nil, fmt.Errorf("%q is not a known option, nor a number between 1 and 254", o.Code)
	}
	value, auto := strings.TrimSpace(o.Value), o.Type == nil || *o.Type == "" || *o.Type == api.DhcpOptionTypeAuto
	kind := x.kind
	if !auto {
		kind = string(*o.Type)
	}
	out := func(v4, v6 string) (l []DhcpValue, _ error) {
		if x.v4 > 0 && v4 != "" {
			l = append(l, DhcpValue{Code: x.v4, Value: v4, Force: Bool(o.Always)})
		}
		if x.v6 > 0 && v6 != "" {
			l = append(l, DhcpValue{Code: x.v6, Six: true, Value: v6, Force: Bool(o.Always)})
		}
		return l, nil
	}
	if !plainText(value) || len(value) > 255 {
		return nil, fmt.Errorf(`The value can have up to 255 characters, without ", \ and #`)
	}
	addresses := List(o.Addresses)
	if value == "" && len(addresses) == 0 {
		var l []DhcpValue
		if x.v4 > 0 {
			l = append(l, DhcpValue{Code: x.v4})
		}
		if x.v6 > 0 {
			l = append(l, DhcpValue{Code: x.v6, Six: true})
		}
		return l, nil
	}
	if a, err := netip.ParseAddr(value); kind == "" && (len(addresses) > 0 || x.v6 > 0 && err == nil && a.Is6()) {
		kind = "addresses"
	}
	v4, v6, err := n.encode(kind, value, addresses)
	if err != nil && auto && !x.named && len(addresses) == 0 {
		// A number without a type goes by what the value looks like, as dnsmasq does it.
		return out(value, value)
	}
	if err != nil {
		return nil, err
	}
	if x.v4 == 121 && v4 != "" && n.Gateway.IsValid() && !slices.Contains(strings.Split(v4, ","), "0.0.0.0/0") {
		// Who gets this option ignores the one with the default gateway (RFC 3442).
		v4 = "0.0.0.0/0," + n.Gateway.String() + "," + v4
	}
	return out(v4, v6)
}

func (n DhcpNetwork) encode(kind, value string, addresses []string) (v4, v6 string, err error) {
	same := func(s string, err error) (string, string, error) { return s, s, err }
	if len(addresses) > 0 && kind != "addresses" && kind != "unifi" && kind != "host" {
		return "", "", fmt.Errorf("This option takes a value, not addresses")
	}
	switch kind {
	case "addresses", "unifi":
		l := slices.Clone(addresses)
		for s := range strings.SplitSeq(value, ",") {
			if s = strings.TrimSpace(s); s != "" {
				l = append(l, s)
			}
		}
		for _, s := range l {
			if _, ok := oneAddress(s); !ok && s != ThisFirewall {
				return "", "", fmt.Errorf("%q is not an IP address", s)
			}
		}
		l4, l6 := n.Hands(l)
		if kind == "unifi" {
			if len(l4) != 1 || len(l) != 1 {
				return "", "", fmt.Errorf("This option takes one IPv4 address")
			}
			a, _ := netip.ParseAddr(l4[0])
			return colons(append([]byte{1, 4}, a.AsSlice()...)), "", nil
		}
		return strings.Join(l4, ","), strings.Join(l6, ","), nil
	case "host":
		if len(addresses) > 1 || len(addresses) == 1 && value != "" {
			return "", "", fmt.Errorf("This option takes one address, name or URL")
		}
		if len(addresses) == 1 {
			value = addresses[0]
		}
		if value == ThisFirewall {
			if !n.Own.IsValid() {
				return "", "", fmt.Errorf("The firewall has no IPv4 address in this network")
			}
			value = n.Own.String()
		}
		if strings.ContainsAny(value, " \t") {
			return "", "", fmt.Errorf("This is a name, an address or a URL, without spaces")
		}
		return same(`"`+value+`"`, nil)
	case "text":
		return same(`"`+value+`"`, nil)
	case "domains":
		l := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' })
		for i, d := range l {
			if l[i] = strings.TrimSuffix(d, "."); len(d) > 253 || !domainRE.MatchString(l[i]) || strings.HasPrefix(d, "*") {
				return "", "", fmt.Errorf("%q is not a domain name", d)
			}
		}
		return same(strings.Join(l, ","), nil)
	case "hex":
		b, err := octets(value)
		return same(colons(b), err)
	case "vendor":
		if b, err := octets(value); err == nil && strings.Contains(value, ":") {
			return same(colons(b), nil)
		}
		return same(`"`+value+`"`, nil)
	case "flag", "boolean":
		switch strings.ToLower(value) {
		case "on", "true", "yes", "1":
			return same("1b", nil)
		case "off", "false", "no", "0":
			return same("0b", nil)
		}
		return "", "", fmt.Errorf("This option is on or off")
	case "uint8":
		return same(whole(value, 0, 1<<8-1, "b"))
	case "uint16":
		return same(whole(value, 0, 1<<16-1, "s"))
	case "uint32":
		return same(whole(value, 0, 1<<32-1, "i"))
	case "int32":
		return same(whole(value, -1<<31, 1<<31-1, "i"))
	case "routes":
		var l []string
		for s := range strings.SplitSeq(value, ",") {
			f := strings.Fields(s)
			if len(f) == 3 && f[1] == "via" {
				f = slices.Delete(f, 1, 2)
			}
			if len(f) != 2 {
				return "", "", fmt.Errorf("Write each route as 10.20.0.0/16 via 192.168.1.2, with commas between them")
			}
			p, err := netip.ParsePrefix(f[0])
			if err != nil || !p.Addr().Is4() || p != p.Masked() {
				return "", "", fmt.Errorf("%q is not an IPv4 network", f[0])
			}
			g, err := netip.ParseAddr(f[1])
			if f[1] == ThisFirewall && n.Own.IsValid() {
				g, err = n.Own, nil
			}
			if err != nil || !g.Is4() {
				return "", "", fmt.Errorf("%q is not an IPv4 address", f[1])
			}
			l = append(l, p.String(), g.String())
		}
		return strings.Join(l, ","), "", nil
	case "timezone", "posix-timezone":
		if value == ThisFirewall {
			value = n.Zone
		}
		if kind == "timezone" {
			if !timezone(value) || value == "" {
				return "", "", fmt.Errorf("%q is not a time zone, such as Europe/Brussels", value)
			}
			return same(`"`+value+`"`, nil)
		}
		if timezone(value) && value != "" {
			if value, err = posixZone(value); err != nil {
				return "", "", err
			}
		}
		if strings.Contains(value, "/") && !strings.Contains(value, ",") {
			return "", "", fmt.Errorf("%q is not a time zone", value)
		}
		return same(`"`+value+`"`, nil)
	}
	// Nothing says what it is.
	return same(value, nil)
}

func whole(s string, least, most int64, size string) (string, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < least || n > most {
		return "", fmt.Errorf("This option takes a number from %d to %d", least, most)
	}
	return strconv.FormatInt(n, 10) + size, nil
}

func octets(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.NewReplacer(":", "", " ", "").Replace(s))
	for p := range strings.SplitSeq(s, ":") {
		if strings.Contains(s, ":") && len(p) != 2 {
			err = hex.ErrLength
		}
	}
	if err != nil || len(b) == 0 {
		return nil, fmt.Errorf("Write bytes in hexadecimal, such as 01:04:c0:a8:01:0a")
	}
	return b, nil
}

// colons writes bytes so that dnsmasq takes them for bytes, also a single one.
func colons(b []byte) string {
	if len(b) == 1 {
		return strconv.Itoa(int(b[0])) + "b"
	}
	l := make([]string, len(b))
	for i, x := range b {
		l[i] = hex.EncodeToString([]byte{x})
	}
	return strings.Join(l, ":")
}

// posixZone writes the rules of a time zone the way small devices understand them,
// such as CET-1CEST,M3.5.0,M10.5.0/3. It looks at years that only the rules cover and
// no table, so the answer stays the same until the rules change.
func posixZone(name string) (string, error) {
	l, err := time.LoadLocation(name)
	if err != nil {
		return "", err
	}
	const first, years = 2040, 12
	abbreviation := func(s string) string {
		if strings.ContainsFunc(s, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') }) {
			return "<" + s + ">"
		}
		return s
	}
	clock := func(s int) string {
		out := strconv.Itoa(s / 3600)
		if s < 0 {
			out = "-" + strconv.Itoa(-s/3600)
			s = -s
		}
		if s%3600 != 0 {
			out += fmt.Sprintf(":%02d", s%3600/60)
		}
		return out
	}
	var into, back []time.Time // to daylight saving time, and to standard time, by the clock on the wall
	var standard, summer string
	var offset, more int
	note := func(t time.Time) {
		if s, o := t.Zone(); t.IsDST() {
			summer, more = s, o
		} else {
			standard, offset = s, o
		}
	}
	note(time.Date(first, 1, 1, 0, 0, 0, 0, l))
	for year := first; year < first+years; year++ {
		for t := time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC); t.Year() == year; {
			_, end := t.In(l).ZoneBounds()
			if end.IsZero() || end.UTC().Year() != year {
				break
			}
			_, before := end.Add(-time.Second).Zone()
			note(end)
			// The rule names the clock before the change.
			wall := end.UTC().Add(time.Duration(before) * time.Second)
			if end.IsDST() {
				into = append(into, wall)
			} else {
				back = append(back, wall)
			}
			t = end.UTC()
		}
	}
	out := abbreviation(standard) + clock(-offset)
	if len(into)+len(back) == 0 {
		return out, nil
	}
	// A change can count from the day before or after, such as the Sunday after a Saturday evening.
	rule := func(l []time.Time) (string, bool) {
		if len(l) != years {
			return "", false
		}
	days:
		for _, shift := range []int{0, -1, 1} {
			last, nth := true, (l[0].AddDate(0, 0, shift).Day()-1)/7+1
			first := l[0].AddDate(0, 0, shift)
			for _, t := range l {
				d := t.AddDate(0, 0, shift)
				if d.Month() != first.Month() || d.Weekday() != first.Weekday() || t.Hour() != l[0].Hour() || t.Minute() != l[0].Minute() {
					continue days
				}
				last = last && d.AddDate(0, 0, 7).Month() != d.Month()
				if (d.Day()-1)/7+1 != nth {
					nth = 0
				}
			}
			if last {
				nth = 5
			}
			if nth == 0 {
				continue
			}
			s := fmt.Sprintf(",M%d.%d.%d", first.Month(), nth, first.Weekday())
			if at := l[0].Hour()*3600 + l[0].Minute()*60 - shift*86400; at != 2*3600 {
				s += "/" + clock(at)
			}
			return s, true
		}
		return "", false
	}
	start, ok1 := rule(into)
	end, ok2 := rule(back)
	if !ok1 || !ok2 {
		return "", fmt.Errorf("The rules of %s do not fit a POSIX time zone by themselves. Write it out, or use the option timezone", name)
	}
	out += abbreviation(summer)
	if more != offset+3600 {
		out += clock(-more)
	}
	return out + start + end, nil
}

// Options that the firewall sets itself, or that are part of the protocol.
var ownOptions = map[int]string{
	1: "", 50: "", 51: "Use the lease time for this",
	52: "", 53: "", 54: "", 55: "", 56: "", 57: "", 58: "", 59: "", 61: "", 82: "",
}

func ownOption6(n int) bool { return n <= 16 || n >= 18 && n <= 20 || n == 25 || n == 26 || n == 39 }

// dhcpOptions checks the options of a network, or of one of its devices. has says which
// settings of their own the network uses.
func (v *checker) dhcpOptions(path []string, options *[]api.DhcpOption, n DhcpNetwork, has map[int]string, zones []api.ZoneAccess) {
	seen4, seen6 := map[int]bool{}, map[int]bool{}
	for _, o := range List(options) {
		p := join(path, "options", o.Code)
		x, ok := dhcpOptionOf(o.Code)
		if !ok {
			v.add(p, "%q is not a known option, nor a number between 1 and 254. Options of DHCPv6 start with v6-", o.Code)
			continue
		}
		if why, own := ownOptions[x.v4]; own && x.v4 > 0 {
			v.add(p, "%s", strings.TrimSpace("The firewall sets option "+o.Code+" itself. "+why))
		} else if x.v6 > 0 && ownOption6(x.v6) {
			v.add(p, "The firewall sets option %s itself", o.Code)
		}
		if s := has[x.v4]; s != "" && x.v4 > 0 {
			v.add(p, "Use the %s setting for this", s)
		}
		if x.v4 > 0 && seen4[x.v4] || x.v6 > 0 && seen6[x.v6] {
			v.add(p, "Option %s is there twice, by its number or under another name", o.Code)
		}
		seen4[x.v4], seen6[x.v6] = true, true
		if o.Type != nil && *o.Type != "" && !o.Type.Valid() {
			v.add(join(p, "type"), "%q is not a type of value", *o.Type)
			continue
		}
		if _, err := n.Values(o); err != nil {
			v.add(join(p, map[bool]string{true: "addresses", false: "value"}[len(List(o.Addresses)) > 0]), "%v", err)
			continue
		}
		own := slices.Contains(List(o.Addresses), ThisFirewall)
		v.serves(join(p, "addresses"), own && x.v4 == 42, zones, api.ZoneAccessNtp, "time")
		v.serves(join(p, "addresses"), own && x.v4 == 6, zones, api.ZoneAccessDns, "DNS answers")
	}
}

// serves reports that devices are sent to a service of the firewall that refuses them.
func (v *checker) serves(p []string, used bool, zones []api.ZoneAccess, need api.ZoneAccess, what string) {
	if used && !slices.Contains(zones, need) {
		v.add(p, "The zone of this network has no %s access, so the firewall gives it no %s. Add %s to its access first", need, what, need)
	}
}

var bootFileRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+:-]*(/[A-Za-z0-9_][A-Za-z0-9_.+:-]*)*$`)

// BootFileName reports whether the TFTP server can have a file with this name.
func BootFileName(s string) bool { return len(s) <= 200 && bootFileRE.MatchString(s) }

func bootURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && plainText(s) && !strings.ContainsAny(s, " ,") && len(s) <= 255
}

// dhcpExtra checks what a DHCP server hands out besides addresses.
func (v *checker) dhcpExtra(d api.DhcpServer, i api.Interface) {
	path := at("dhcp", d.Interface)
	n := NetworkOfDhcp(v.c, d)
	var zones []api.ZoneAccess
	for _, z := range v.c.Zones {
		if z.Access != nil && slices.Contains(z.Interfaces, d.Interface) {
			zones = append(zones, *z.Access...)
		}
	}
	if g := Str(d.Gateway); g != "" && g != ThisFirewall && g != NoGateway {
		a, err := netip.ParseAddr(g)
		if err != nil || !a.Is4() {
			v.add(join(path, "gateway"), "%q is not an IPv4 address", g)
		} else if p, ok := DHCPNetwork(i, a); !ok || p.Addr() != n.Own && n.Own.IsValid() {
			v.add(join(path, "gateway"), "The gateway must be in the network of %s", d.Interface)
		}
	}
	v.serves(join(path, "dnsServers"), slices.Contains(List(d.DnsServers), ThisFirewall), zones, api.ZoneAccessDns, "DNS answers")
	v.serves(join(path, "ntpServers"), slices.Contains(List(d.NtpServers), ThisFirewall), zones, api.ZoneAccessNtp, "time")
	for _, s := range List(d.NtpServers) {
		if _, ok := oneAddress(s); !ok && s != ThisFirewall {
			v.add(join(path, "ntpServers"), "%q is not an IP address", s)
		}
	}
	if s := strings.TrimSuffix(Str(d.Domain), "."); s != "" && (len(s) > 253 || !domainRE.MatchString(s) || strings.HasPrefix(s, "*")) {
		v.add(join(path, "domain"), "%q is not a domain name", s)
	}
	has := map[int]string{6: "DNS servers"}
	if Str(d.Gateway) != "" {
		has[3] = "gateway"
	}
	if len(List(d.NtpServers)) > 0 {
		has[42] = "NTP servers"
	}
	if Str(d.Domain) != "" {
		has[15] = "domain"
	}
	v.dhcpOptions(path, d.Options, n, has, zones)
	for _, r := range List(d.Reservations) {
		own := n
		for _, o := range List(r.Options) {
			if x, _ := dhcpOptionOf(o.Code); x.v4 == 3 {
				own = n.Instead(o)
			}
		}
		v.dhcpOptions(join(path, "reservations", r.Name), r.Options, own, nil, zones)
	}
	if b := d.Boot; b != nil {
		p := join(path, "boot")
		if s := Str(b.Server); s != "" && s != ThisFirewall {
			if a, err := netip.ParseAddr(s); err != nil || !a.Is4() {
				v.add(join(p, "server"), "%q is not an IPv4 address", s)
			}
		}
		for name, s := range map[string]*string{"bios": b.Bios, "uefi": b.Uefi, "uefiArm64": b.UefiArm64, "ipxe": b.Ipxe} {
			if s := Str(s); s != "" && !BootFileName(strings.TrimPrefix(s, "/")) && (name != "ipxe" || !bootURL(s) && !strings.HasPrefix(s, "tftp://")) || !plainText(s) || strings.ContainsAny(s, " ,") {
				v.add(join(p, name), "%q is not the name of a file, such as boot/ipxe.efi", s)
			}
		}
		for name, s := range map[string]*string{"httpUrl": b.HttpUrl, "httpUrlArm64": b.HttpUrlArm64} {
			if s := Str(s); s != "" && !bootURL(s) {
				v.add(join(p, name), "%q is not a URL, such as http://192.168.1.10/ipxe.efi", s)
			}
		}
		if boots(b) && !n.Own.IsValid() {
			v.add(p, "Network boot needs a range of IPv4 addresses")
		}
	}
}

// Instead returns n with the gateway of an option.
func (n DhcpNetwork) Instead(router api.DhcpOption) DhcpNetwork {
	n.Gateway = netip.Addr{}
	if l, err := n.Values(router); err == nil && len(l) > 0 {
		first, _, _ := strings.Cut(l[0].Value, ",")
		n.Gateway, _ = netip.ParseAddr(first)
	}
	return n
}

func boots(b *api.DhcpBoot) bool {
	return b != nil && (Str(b.Bios) != "" || Str(b.Uefi) != "" || Str(b.UefiArm64) != "" || Str(b.HttpUrl) != "" || Str(b.HttpUrlArm64) != "" || Str(b.Ipxe) != "")
}

// TftpInterfaces lists the networks that the TFTP server of the firewall serves: those
// whose devices are told to ask it.
func TftpInterfaces(c Config) []string {
	var out []string
	for _, d := range c.Dhcp {
		b := d.Boot
		own := b != nil && (Str(b.Server) == "" || Str(b.Server) == ThisFirewall) && (Str(b.Bios) != "" || Str(b.Uefi) != "" || Str(b.UefiArm64) != "" || Str(b.Ipxe) != "" && !strings.Contains(*b.Ipxe, "://"))
		options := slices.Clone(List(d.Options))
		for _, r := range List(d.Reservations) {
			options = append(options, List(r.Options)...)
		}
		n := NetworkOfDhcp(c, d)
		for _, o := range options {
			x, _ := dhcpOptionOf(o.Code)
			if x.v4 != 66 && x.v4 != 150 || !n.Own.IsValid() {
				continue
			}
			l := append(strings.Split(strings.ReplaceAll(o.Value, " ", ""), ","), List(o.Addresses)...)
			own = own || slices.Contains(l, ThisFirewall) || slices.Contains(l, n.Own.String())
		}
		if own && n.Own.IsValid() {
			out = append(out, d.Interface)
		}
	}
	return out
}
