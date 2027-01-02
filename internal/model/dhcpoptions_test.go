package model

import (
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// The command line and the documentation of the API offer exactly the options that exist.
func TestDhcpOptionNamesAreOffered(t *testing.T) {
	var names []string
	codes := map[int]string{}
	for _, k := range KnownDhcpOptions() {
		names = append(names, k.Name)
		if !k.Category.Valid() || k.Code == nil && k.CodeIpv6 == nil {
			t.Errorf("%s: category %q, or no number", k.Name, k.Category)
		}
		if k.Code != nil {
			if other := codes[*k.Code]; other != "" && *k.Code != 43 {
				t.Errorf("%s and %s have one number", k.Name, other)
			}
			codes[*k.Code] = k.Name
		}
		if k.Example != nil {
			if _, err := (DhcpNetwork{}).Values(api.DhcpOption{Code: k.Name, Value: *k.Example}); err != nil {
				t.Errorf("the example of %s: %v", k.Name, err)
			}
		}
	}
	if got := schema.Root.At("dhcp").ByJSON("options").ByJSON("code").Values; !slices.Equal(got, names) {
		t.Errorf("x-cli-values of the option code in api/openapi.yaml are\n%s\nand should be\n%s", strings.Join(got, ", "), strings.Join(names, ", "))
	}
}

func TestDhcpOptionValues(t *testing.T) {
	own := netip.MustParseAddr("192.168.1.1")
	n := DhcpNetwork{Own: own, Gateway: own, Zone: "Asia/Dubai"}
	for _, x := range []struct {
		code, kind, value, addresses string
		want                         string // code=value for each, 6: in front for DHCPv6
	}{
		{"tftp-server", "", "http://prov.example.com/p/boot?a=1,b", "", `66="http://prov.example.com/p/boot?a=1,b"`},
		{"66", "", "192.168.1.9", "", `66="192.168.1.9"`},
		{"tftp-server", "", "", "firewall", `66="192.168.1.1"`},
		{"tftp-servers", "", "", "firewall 192.168.1.9", "150=192.168.1.1,192.168.1.9"},
		{"ntp-servers", "", "", "firewall 2001:db8::5", "42=192.168.1.1 6:56=[::],[2001:db8::5]"},
		{"42", "", "192.168.1.9,192.168.1.8", "", "42=192.168.1.9,192.168.1.8"},
		{"domain-search", "", "a.example, b.example", "", "119=a.example,b.example 6:24=a.example,b.example"},
		{"static-routes", "", "10.20.0.0/16 via 192.168.1.2", "", "121=0.0.0.0/0,192.168.1.1,10.20.0.0/16,192.168.1.2"},
		{"static-routes", "", "0.0.0.0/0 via 192.168.1.3", "", "121=0.0.0.0/0,192.168.1.3"},
		{"unifi-controller", "", "", "192.168.1.10", "43=01:04:c0:a8:01:0a"},
		{"vendor-specific", "", "01:04:c0:a8:01:0a", "", "43=01:04:c0:a8:01:0a"},
		{"vendor-specific", "", "airwave", "", `43="airwave"`},
		{"interface-mtu", "", "9000", "", "26=9000s"},
		{"time-offset", "", "-3600", "", "2=-3600i"},
		{"ip-forwarding", "", "off", "", "19=0b"},
		{"timezone", "", "firewall", "", `101="Asia/Dubai" 6:42="Asia/Dubai"`},
		{"posix-timezone", "", "Europe/Brussels", "", `100="CET-1CEST,M3.5.0,M10.5.0/3" 6:41="CET-1CEST,M3.5.0,M10.5.0/3"`},
		{"router", "", "", "", "3="},
		{"200", "", "1.2.3.4", "", "200=1.2.3.4"},
		{"200", "text", "1.2.3.4", "", `200="1.2.3.4"`},
		{"200", "hex", "41", "", "200=65b"},
		{"200", "hex", "0a0b", "", "200=0a:0b"},
		{"200", "uint32", "7", "", "200=7i"},
		{"v6-59", "text", "http://x/y", "", `6:59="http://x/y"`},
		{"v6-32", "", "2001:db8::1", "", "6:32=[2001:db8::1]"},
		// What earlier versions took stays possible.
		{"26", "", "01:02", "", "26=01:02"},
	} {
		o := api.DhcpOption{Code: x.code, Value: x.value}
		if x.kind != "" {
			o.Type = Ptr(api.DhcpOptionType(x.kind))
		}
		if x.addresses != "" {
			o.Addresses = Ptr(strings.Fields(x.addresses))
		}
		l, err := n.Values(o)
		var got []string
		for _, v := range l {
			got = append(got, map[bool]string{true: "6:"}[v.Six]+strings.TrimSpace(itoa(v.Code))+"="+v.Value)
		}
		if s := strings.Join(got, " "); s != x.want || err != nil {
			t.Errorf("%s %q %s: %s %v, want %s", x.code, x.value, x.addresses, s, err, x.want)
		}
	}
	for _, x := range [][3]string{
		{"ntp-servers", "", "pool.example.com"}, {"interface-mtu", "", "70000"}, {"nonsense", "", "1"}, {"300", "", "1"}, {"static-routes", "", "10.1.0.0/16"},
		{"timezone", "", "Mars/Base"}, {"200", "hex", "0g"}, {"200", "uint8", "256"}, {"tftp-server", "", `a"b`}, {"tftp-server", "", "a\nb"}, {"domain-search", "", "a_b!.example"},
		{"static-routes", "", "10.1.2.3/16 via 192.168.1.2"},
	} {
		o := api.DhcpOption{Code: x[0], Value: x[2]}
		if x[1] != "" {
			o.Type = Ptr(api.DhcpOptionType(x[1]))
		}
		if l, err := n.Values(o); err == nil {
			t.Errorf("%v is taken as %v", x, l)
		}
	}
}

func itoa(n int) string {
	return strings.TrimLeft(string([]byte{'0' + byte(n/100), '0' + byte(n/10%10), '0' + byte(n%10)}), "0")
}

// The rules come from the last line of the same zone in the database of Debian.
func TestPosixZones(t *testing.T) {
	for _, z := range []string{"Europe/Brussels", "Asia/Dubai", "America/New_York", "Australia/Sydney", "Asia/Kolkata", "America/St_Johns", "Europe/London", "Europe/Dublin", "Pacific/Auckland", "Pacific/Chatham", "America/Santiago", "UTC", "Africa/Casablanca", "Australia/Lord_Howe", "Asia/Tokyo", "America/Nuuk"} {
		b, err := os.ReadFile("/usr/share/zoneinfo/" + z)
		if err != nil {
			t.Skip("no time zone database here")
		}
		l := strings.Split(strings.TrimSpace(string(b)), "\n")
		got, err := posixZone(z)
		t.Logf("%s: %s", z, got)
		if want := l[len(l)-1]; err != nil && z != "Europe/Dublin" {
			t.Errorf("%s: %v, want %s", z, err, want)
		} else if got != want && z != "Europe/Dublin" {
			t.Errorf("%s is %s, want %s", z, got, want)
		}
	}
}

func TestDhcpOptionProblems(t *testing.T) {
	base := func() Config {
		return Config{
			Interfaces: []api.Interface{{Name: "lan", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.1.1/24"}}},
			Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan"}, Access: &[]api.ZoneAccess{api.ZoneAccessDns}}},
			Dhcp:       []api.DhcpServer{{Interface: "lan", Start: "192.168.1.100", End: "192.168.1.200", Reservations: &[]api.Reservation{{Name: "phone", Mac: "02:00:00:00:00:01", Address: "192.168.1.20"}}}},
		}
	}
	problems := func(change func(d *api.DhcpServer)) string {
		c := base()
		change(&c.Dhcp[0])
		var out []string
		for _, p := range Validate(c) {
			if p.Path[0] == "dhcp" {
				out = append(out, strings.Join(p.Path[2:], ".")+": "+p.Message)
			}
		}
		return strings.Join(out, "; ")
	}
	option := func(code, value string, addresses ...string) *[]api.DhcpOption {
		return &[]api.DhcpOption{{Code: code, Value: value, Addresses: &addresses}}
	}
	for name, x := range map[string]struct {
		change func(d *api.DhcpServer)
		want   string
	}{
		"all fine": {func(d *api.DhcpServer) {
			d.Gateway, d.Domain, d.DnsServers = Ptr("192.168.1.2"), Ptr("lab.example"), &[]string{"firewall", "9.9.9.9"}
			d.Boot = &api.DhcpBoot{Uefi: Ptr("ipxe.efi"), Ipxe: Ptr("http://192.168.1.9/menu.ipxe"), HttpUrl: Ptr("http://192.168.1.9/ipxe.efi")}
			(*d.Reservations)[0].Options = option("dns-servers", "", "9.9.9.9")
		}, ""},
		"no gateway":          {func(d *api.DhcpServer) { d.Gateway = Ptr("none") }, ""},
		"gateway elsewhere":   {func(d *api.DhcpServer) { d.Gateway = Ptr("10.0.0.1") }, "gateway: The gateway must be in the network of lan"},
		"time without access": {func(d *api.DhcpServer) { d.NtpServers = &[]string{"firewall"} }, "ntpServers: The zone of this network has no ntp access"},
		"two gateways":        {func(d *api.DhcpServer) { d.Gateway, d.Options = Ptr("192.168.1.2"), option("3", "192.168.1.3") }, "options.3: Use the gateway setting"},
		"DNS has a setting":   {func(d *api.DhcpServer) { d.Options = option("dns-servers", "", "9.9.9.9") }, "options.dns-servers: Use the DNS servers setting"},
		"twice by name": {func(d *api.DhcpServer) {
			d.Options = &[]api.DhcpOption{{Code: "66", Value: "a"}, {Code: "tftp-server", Value: "b"}}
		}, "options.tftp-server: Option tftp-server is there twice"},
		"own option":             {func(d *api.DhcpServer) { d.Options = option("51", "1") }, "options.51: The firewall sets option 51 itself. Use the lease time"},
		"own option of DHCPv6":   {func(d *api.DhcpServer) { d.Options = option("v6-3", "1") }, "options.v6-3: The firewall sets option v6-3 itself"},
		"boot file with a comma": {func(d *api.DhcpServer) { d.Boot = &api.DhcpBoot{Bios: Ptr("a,b")} }, "boot.bios: \"a,b\" is not the name of a file"},
		"boot file above":        {func(d *api.DhcpServer) { d.Boot = &api.DhcpBoot{Bios: Ptr("../users.json")} }, "boot.bios: \"../users.json\" is not the name of a file"},
		"of a device":            {func(d *api.DhcpServer) { (*d.Reservations)[0].Options = option("ntp-servers", "x") }, "reservations.phone.options.ntp-servers.value: \"x\" is not an IP address"},
	} {
		if got := problems(x.change); x.want == "" && got != "" || !strings.HasPrefix(got, x.want) {
			t.Errorf("%s: %s, want %s", name, got, x.want)
		}
	}
}
