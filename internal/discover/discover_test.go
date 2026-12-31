package discover

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/diag"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func TestMakers(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("Registry,Assignment,Organization Name,Organization Address\n"+s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("oui.csv", "MA-L,001122,\"Apple, Inc.\",1 Infinite Loop\nMA-L,70B3D5,IEEE Registration Authority,x\nMA-L,AABBCC,Never,x\n")
	write("oui36.csv", "MA-S,70B3D5F2F,TELEPLATFORMS Co.,\"Polbina st., 3/1 \"\n")
	got := makers(dir, []string{"00:11:22:33:44:55", "70:b3:d5:f2:f0:01", "70:b3:d5:00:00:01", "aa:bb:cc:00:00:01"})
	if len(got) != 2 || got["00:11:22:33:44:55"] != "Apple" || got["70:b3:d5:f2:f0:01"] != "TELEPLATFORMS" {
		t.Errorf("got %v", got)
	}
	for in, want := range map[string]string{"Espressif Inc.": "Espressif", "TP-LINK TECHNOLOGIES CO.,LTD.": "TP-LINK TECHNOLOGIES", "Sonos, Inc.": "Sonos", "Samsung Electronics Co.,Ltd": "Samsung Electronics", "AVM GmbH": "AVM", "Private": "", "Nintendo Co.,Ltd": "Nintendo"} {
		if got := maker(in); got != want {
			t.Errorf("%q became %q, not %q", in, got, want)
		}
	}
}

func TestKind(t *testing.T) {
	for want, rs := range map[api.DeviceKind][]record{
		api.DeviceKindPhone:     {{Hostname: "Anns-iPhone", Maker: "Apple"}, {Hostname: "Galaxy-S24"}, {Model: "iPhone16,1"}},
		api.DeviceKindTv:        {{Model: "Chromecast Ultra", Services: []string{"_googlecast._tcp"}}, {Model: "AppleTV14,1", Services: []string{"_airplay._tcp"}}},
		api.DeviceKindSpeaker:   {{Model: "Google Home", Services: []string{"_googlecast._tcp"}}, {Maker: "Sonos"}},
		api.DeviceKindPrinter:   {{Services: []string{"_http._tcp", "_ipp._tcp"}}},
		api.DeviceKindSmartHome: {{Maker: "Espressif"}, {Services: []string{"_hap._tcp"}}},
		api.DeviceKindNetwork:   {{Maker: "Ubiquiti"}, {About: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}},
		api.DeviceKindComputer:  {{Hostname: "DESKTOP-4F2K1"}, {Model: "MacBookPro18,1"}},
		"":                      {{Maker: "Intel Corporate"}, {}, {Hostname: "wlan0"}},
	} {
		for _, r := range rs {
			if got := r.kind(); got != want {
				t.Errorf("%+v is %q, not %q", r, got, want)
			}
		}
	}
}

// answer starts a device on a port of its own that gives an answer to each packet.
func answer(t *testing.T, f func([]byte) []byte) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if a := f(b[:n]); a != nil {
				_, _ = c.WriteTo(a, from)
			}
		}
	}()
	_, port, _ := net.SplitHostPort(c.LocalAddr().String())
	return port
}

func speaks(t *testing.T) func([]byte) []byte {
	return func(b []byte) []byte {
		var q dnsmessage.Message
		if err := q.Unpack(b); err != nil {
			t.Error(err)
			return nil
		}
		name := dnsmessage.MustNewName
		m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}}
		ptr := func(of dnsmessage.Name, to string) {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: of, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}, Body: &dnsmessage.PTRResource{PTR: name(to)}})
		}
		for _, x := range q.Questions {
			switch x.Name.String() {
			case "1.0.0.127.in-addr.arpa.":
				ptr(x.Name, "a1b2.local.")
			case "_services._dns-sd._udp.local.":
				ptr(x.Name, "_googlecast._tcp.local.")
			case "_googlecast._tcp.local.":
				ptr(x.Name, "Chromecast-1._googlecast._tcp.local.")
				m.Additionals = append(m.Additionals, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name("Chromecast-1._googlecast._tcp.local."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
					Body: &dnsmessage.TXTResource{TXT: []string{"fn=Living room\x1b[31m TV", "md=Chromecast"}}})
			}
		}
		out, err := m.Pack()
		if err != nil {
			t.Error(err)
		}
		return out
	}
}

func TestAsk(t *testing.T) {
	a := netip.MustParseAddr("127.0.0.1")
	nobody := answer(t, func([]byte) []byte { return nil })
	got := ask(context.Background(), "", a, ports{answer(t, speaks(t)), nobody, nobody})
	if got.Name != "Living room[31m TV" || got.Model != "Chromecast" || !slices.Equal(got.Services, []string{"_googlecast._tcp"}) {
		t.Errorf("mDNS: %+v", got)
	}

	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("asked another machine") }))
	t.Cleanup(other.Close)
	device := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		fmt.Fprint(w, `<root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:x:device:MediaRenderer:1</deviceType><friendlyName>Kitchen</friendlyName><manufacturer>Sonos, Inc.</manufacturer><modelName>One</modelName></device></root>`)
	}))
	t.Cleanup(device.Close)
	ssdp := func(location string) string {
		return answer(t, func(b []byte) []byte {
			if !strings.HasPrefix(string(b), "M-SEARCH * HTTP/1.1\r\n") {
				t.Errorf("got %q", b)
			}
			return []byte("HTTP/1.1 200 OK\r\nLOCATION: " + location + "\r\n\r\n")
		})
	}
	windows := answer(t, func(b []byte) []byte {
		out := append(slices.Clone(b[:12]), make([]byte, 34+4+4+2)...)
		out[2] = 0x84
		out = append(out, 2)
		out = append(out, "WORKGROUP      \x00\x84\x00"...)
		return append(out, "DESKTOP-4F2K1  \x00\x04\x00"...)
	})
	quiet := func(ssdp, netbios string) answers {
		var out answers
		done := make(chan struct{})
		go func() { out = ask(context.Background(), "", a, ports{nobody, ssdp, netbios}); close(done) }()
		<-done
		return out
	}
	for _, x := range []struct {
		location, name, maker string
	}{{device.URL + "/d.xml", "Kitchen", "Sonos, Inc."}, {device.URL + "/away", "DESKTOP-4F2K1", ""}, {"http://localhost:1/x", "DESKTOP-4F2K1", ""}, {"file:///etc/passwd", "DESKTOP-4F2K1", ""}} {
		t.Run(x.location, func(t *testing.T) {
			t.Parallel()
			if got := quiet(ssdp(x.location), windows); got.Name != x.name || got.Maker != x.maker {
				t.Errorf("%+v", got)
			}
		})
	}
}

func TestBadAnswers(t *testing.T) {
	for _, b := range [][]byte{nil, {0x4e, 0x47, 0x84}, append(append([]byte{0x4e, 0x47, 0x84}, make([]byte, 53)...), 200, 1, 2)} {
		if n := netbiosName(b); n != "" {
			t.Errorf("%v gave %q", b, n)
		}
	}
}

type place struct {
	*Manager
	at     time.Time
	kernel []Neighbour
	names  map[string]string
}

func newPlace(t *testing.T, path string) *place {
	p := &place{Manager: New(path), at: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC), names: map[string]string{}}
	p.dir = t.TempDir()
	p.now = func() time.Time { return p.at }
	p.Neighbours = func(context.Context) ([]Neighbour, error) { return p.kernel, nil }
	p.Names = func() map[string]string { return p.names }
	return p
}

var inside = []diag.Inside{
	{Interface: "lan", Network: netip.MustParsePrefix("192.168.1.0/24"), Own: netip.MustParseAddr("192.168.1.1")},
	{Interface: "lan", Network: netip.MustParsePrefix("2001:db8::/64"), Own: netip.MustParseAddr("2001:db8::1")},
}

func TestDevicesComeAndGo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.json")
	p := newPlace(t, path)
	const mac = "00:11:22:33:44:55"
	p.names[mac] = "laptop"
	p.kernel = []Neighbour{
		{"192.168.1.20", "lan", "00:11:22:33:44:55", true},
		{"2001:db8::20", "lan", "00:11:22:33:44:55", true},
		{"fe80::20", "lan", "00:11:22:33:44:55", true},
		{"203.0.113.1", "wan", "00:00:5e:00:01:01", true}, // the provider
		{"192.168.1.21", "lan", "", false},                // nobody
		{"192.168.1.255", "lan", "ff:ff:ff:ff:ff:ff", true},
	}
	p.look(context.Background(), inside)
	l := p.List()
	if len(l) != 1 || l[0].MAC != mac || !l[0].Connected || l[0].Hostname != "laptop" || !slices.Equal(l[0].Addresses, []string{"192.168.1.20", "2001:db8::20"}) {
		t.Fatalf("got %+v", l)
	}
	if u := p.unasked(); len(u) != 1 || len(p.unasked()) != 0 {
		t.Errorf("asks %v", u)
	}
	// What it says stays while it sleeps.
	p.learn(mac, answers{Name: "Ann's laptop"})
	p.learn(mac, answers{})

	p.kernel[0].Alive, p.kernel[1].Alive = false, false
	p.at = p.at.Add(10 * time.Minute)
	p.look(context.Background(), inside)
	if l = p.List(); l[0].Connected || l[0].Name != "Ann's laptop" {
		t.Errorf("still here: %+v", l)
	}
	// It comes back with another address.
	p.kernel = []Neighbour{{"192.168.1.30", "lan", mac, true}}
	p.at = p.at.Add(24 * time.Hour)
	p.look(context.Background(), inside)
	if l = p.List(); !l[0].Connected || !slices.Equal(l[0].Addresses, []string{"192.168.1.30"}) {
		t.Errorf("got %+v", l)
	}

	p.Save()
	again := newPlace(t, path)
	again.at = p.at
	if got := again.List(); len(got) != 1 || got[0].First != l[0].First || got[0].Name != "Ann's laptop" {
		t.Errorf("after a restart: %+v", got)
	}
	again.at = p.at.Add(31 * 24 * time.Hour)
	again.expire(60)
	if len(again.List()) != 1 {
		t.Error("forgot too early")
	}
	again.expire(0)
	if len(again.List()) != 0 {
		t.Error("not forgotten")
	}
	p.forget()
	if _, err := os.Stat(path); !os.IsNotExist(err) || len(p.List()) != 0 {
		t.Error("turned off, and still remembers")
	}
}

func TestNumberOfDevicesIsLimited(t *testing.T) {
	p := newPlace(t, filepath.Join(t.TempDir(), "x"))
	for i := range most + 10 {
		p.at = p.at.Add(time.Second)
		p.kernel = []Neighbour{{"192.168.1.20", "lan", fmt.Sprintf("02:00:00:00:%02x:%02x", i/256, i%256), true}}
		p.look(context.Background(), inside)
	}
	l := p.List()
	if len(l) != most || l[0].MAC != "02:00:00:00:00:0a" {
		t.Errorf("%d devices, the first is %s", len(l), l[0].MAC)
	}
	for i := range 50 {
		p.kernel = []Neighbour{{fmt.Sprintf("192.168.1.%d", 100+i), "lan", l[0].MAC, true}}
		p.look(context.Background(), inside)
	}
	if n := len(p.List()[0].Addresses); n > addresses {
		t.Errorf("%d addresses", n)
	}
}

func TestReport(t *testing.T) {
	p := newPlace(t, filepath.Join(t.TempDir(), "x"))
	see := func(mac string) {
		p.kernel = []Neighbour{{"192.168.1.20", "lan", mac, true}}
		p.look(context.Background(), inside)
		p.at = p.at.Add(time.Minute)
	}
	n := 0
	events.Subscribe(func(e events.Event) {
		if e.Kind == "device" {
			n++
		}
	})
	told := func() bool {
		before := n
		p.report(true, false)
		return n != before
	}
	see("00:11:22:33:44:55")
	if told() {
		t.Error("told about a device while everything is new")
	}
	p.at = p.at.Add(2 * time.Hour)
	see("00:11:22:33:44:66")
	if !told() || told() {
		t.Error("not told exactly once")
	}
}

func TestHosts(t *testing.T) {
	for n, want := range map[string]int{"192.168.1.0/24": 254, "10.0.0.0/22": 1022, "10.0.0.0/21": 0, "10.0.0.0/31": 2, "10.0.0.0/30": 2, "10.0.0.1/32": 0, "2001:db8::/120": 0} {
		if got := len(slices.Collect(hosts(netip.MustParsePrefix(n)))); got != want {
			t.Errorf("%s: %d, not %d", n, got, want)
		}
	}
}

func TestTurnedOff(t *testing.T) {
	p := newPlace(t, filepath.Join(t.TempDir(), "x"))
	p.kernel = []Neighbour{{"192.168.1.20", "lan", "00:11:22:33:44:55", true}}
	p.Inside = func(model.Config) []diag.Inside { return inside }
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.Run(ctx, func() model.Config {
			return model.Config{DeviceDetection: &api.DeviceDetection{Disabled: model.Ptr(true)}}
		})
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	stop()
	<-done
	if len(p.List()) != 0 {
		t.Error("found devices while turned off")
	}
}
