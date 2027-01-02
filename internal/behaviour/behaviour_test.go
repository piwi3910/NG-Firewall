package behaviour

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/report"
)

const camera = "02:00:00:00:00:0a"

var (
	home  = netip.MustParseAddr("192.0.2.10")
	start = time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
)

type told struct {
	check, text string
	quiet       bool
}

type world struct {
	*Manager
	at   time.Time
	told []told
}

func config(change func(*api.Behaviour)) model.Config {
	b := &api.Behaviour{Enabled: model.Ptr(true)}
	if change != nil {
		change(b)
	}
	return model.Config{Reporting: &api.Reporting{Enabled: model.Ptr(true)}, Behaviour: b}
}

func begin(t *testing.T, dir string) *world {
	w := &world{Manager: New(dir), at: start}
	w.now = func() time.Time { return w.at }
	w.Tell = func(_ netip.Addr, check, text string, quiet bool) { w.told = append(w.told, told{check, text, quiet}) }
	w.Follow(config(nil), []string{"lan0"}, nil, nil)
	return w
}

func (w *world) loud() (out []told) {
	for _, x := range w.told {
		if !x.quiet {
			out = append(out, x)
		}
	}
	return out
}

func (w *world) sends(country string, port int, bytes int64) {
	w.Flow(Flow{At: w.at, Device: camera, Name: "camera", Addr: home, Peer: netip.MustParseAddr("198.51.100.7"), Outward: true, Country: country, Protocol: "tcp", Port: port, New: true, Sent: bytes, Received: 100})
}

// week is a usual one, with 50 MB in an hour each day.
func (w *world) week(countries ...string) {
	for range 7 {
		for _, c := range countries {
			w.sends(c, 443, 50e6/int64(len(countries)))
		}
		w.at = w.at.Add(24 * time.Hour)
	}
}

func TestCountry(t *testing.T) {
	w := begin(t, t.TempDir())
	w.sends("NL", 443, 1000)
	w.sends("BR", 443, 1000)
	w.week("NL", "DE")
	if len(w.told) != 0 {
		t.Fatalf("told while learning: %v", w.told)
	}
	w.sends("RU", 123, 1000) // a time server of a pool
	w.sends("", 443, 1000)
	w.Flow(Flow{At: w.at, Device: camera, Addr: home, Outward: true, Country: "RU", Protocol: "tcp", Port: 443, Sent: 60})
	if len(w.told) != 0 {
		t.Fatalf("told about nothing: %v", w.told)
	}
	w.sends("KR", 443, 1000)
	if len(w.loud()) != 1 || w.told[0].check != "country" || !strings.Contains(w.told[0].text, "camera connected to South Korea for the first time (198.51.100.7, tcp 443). So far it only used Brazil, Germany, Netherlands") {
		t.Fatalf("%+v", w.told)
	}
	// It goes on, which quarantine wants to know and people do not.
	w.sends("KR", 443, 1000)
	w.at = w.at.Add(2 * time.Minute)
	w.sends("KR", 443, 1000)
	if len(w.told) != 2 || len(w.loud()) != 1 {
		t.Fatalf("%+v", w.told)
	}
	s := w.Status()
	if len(s.Findings) != 1 || !s.Devices[0].Known || len(s.Devices[0].Countries) != 3 {
		t.Fatalf("%+v", s)
	}
	if _, err := w.Accept(s.Findings[0].Id); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Accept(s.Findings[0].Id); err == nil {
		t.Error("accepted twice")
	}
	w.at = w.at.Add(time.Hour)
	w.sends("KR", 443, 1000)
	if len(w.told) != 2 || len(w.Status().Findings) != 0 {
		t.Errorf("still told after it was called normal: %+v", w.told)
	}
}

// A computer reaches new countries all the time.
func TestTraveller(t *testing.T) {
	w := begin(t, t.TempDir())
	for _, c := range []string{"NL", "DE", "US", "FR", "GB", "IE", "SE", "FI", "JP"} {
		w.sends(c, 443, 1000)
	}
	w.week("NL")
	w.sends("KR", 443, 1<<20)
	if len(w.told) != 0 {
		t.Fatalf("%+v", w.told)
	}
	w.sends("KR", 443, 30<<20)
	if len(w.loud()) != 1 || !strings.Contains(w.told[0].text, "sent 32 MB to South Korea, where it never was before") {
		t.Fatalf("%+v", w.told)
	}
	w.sends("US", 443, 30<<20)
	if len(w.told) != 1 {
		t.Errorf("a country from before: %+v", w.told)
	}
}

func TestVolume(t *testing.T) {
	w := begin(t, t.TempDir())
	w.week("NL")
	w.sends("NL", 443, 240e6)
	if len(w.told) != 0 {
		t.Fatalf("not far more: %+v", w.told)
	}
	w.sends("NL", 443, 20e6)
	if len(w.loud()) != 1 || w.told[0].check != "volume" || !strings.Contains(w.told[0].text, "sent 260 MB to the internet in an hour. The most in an hour so far was 50 MB") {
		t.Fatalf("%+v", w.told)
	}
	// What was unusual does not become usual by itself.
	w.at = w.at.Add(25 * time.Hour)
	w.sends("NL", 443, 300e6)
	if len(w.loud()) != 2 {
		t.Fatalf("not told on the next day: %+v", w.told)
	}
	id := w.Status().Findings[0].Id
	if _, err := w.Accept(id); err != nil {
		t.Fatal(err)
	}
	w.at = w.at.Add(24 * time.Hour)
	w.sends("NL", 443, 400e6)
	if len(w.loud()) != 2 {
		t.Errorf("told about what is normal: %+v", w.told)
	}
	w.sends("NL", 443, 2e9)
	if len(w.loud()) != 3 {
		t.Errorf("far more than what is normal: %+v", w.told)
	}
}

func (w *world) scan(n int) {
	for i := range n {
		w.asked("lan0", camera, home, netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)}))
	}
}

func TestScan(t *testing.T) {
	w := begin(t, t.TempDir())
	w.scan(59)
	w.asked("wan0", camera, home, netip.MustParseAddr("192.0.2.99"))
	if len(w.told) != 0 {
		t.Fatalf("a new device may look around a little: %+v", w.told)
	}
	w.scan(60)
	if len(w.loud()) != 1 || w.told[0].check != "scan" || !strings.Contains(w.told[0].text, "tried 60 addresses") {
		t.Fatalf("%+v", w.told)
	}

	w = begin(t, t.TempDir())
	for range 7 {
		w.scan(10)
		w.at = w.at.Add(24 * time.Hour)
	}
	w.scan(29)
	if len(w.told) != 0 {
		t.Fatalf("%+v", w.told)
	}
	w.scan(30)
	if len(w.loud()) != 1 {
		t.Fatalf("three times the usual: %+v", w.told)
	}

	// Ports of one device, and one port all over the internet.
	w = begin(t, t.TempDir())
	try := func(n int, f func(i int) (netip.Addr, int, bool)) {
		for i := range n {
			a, port, out := f(i)
			w.Refused(Flow{At: w.at, Device: camera, Addr: home, Peer: a, Port: port, Protocol: "tcp", Outward: out})
		}
	}
	try(100, func(i int) (netip.Addr, int, bool) { return netip.MustParseAddr("10.0.0.5"), 1 + i, false })
	if len(w.loud()) != 1 || !strings.Contains(w.told[0].text, "100 ports of 10.0.0.5") {
		t.Fatalf("%+v", w.told)
	}
	w = begin(t, t.TempDir())
	try(200, func(i int) (netip.Addr, int, bool) { return netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 443, true })
	if len(w.told) != 0 {
		t.Fatalf("a browser: %+v", w.told)
	}
	try(60, func(i int) (netip.Addr, int, bool) { return netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 23, true })
	if len(w.loud()) != 1 {
		t.Fatalf("a worm: %+v", w.told)
	}
}

func TestChecksAndExceptions(t *testing.T) {
	w := begin(t, t.TempDir())
	w.week("NL")
	w.Follow(config(func(b *api.Behaviour) { b.Checks = &[]api.BehaviourChecks{"scan"} }), nil, nil, nil)
	w.sends("KR", 443, 900e6)
	if len(w.told) != 0 {
		t.Errorf("a check that is off: %+v", w.told)
	}
	w = begin(t, t.TempDir())
	w.week("NL")
	w.Follow(config(nil), []string{"lan0"}, func(d string, _ netip.Addr) bool { return d == camera }, nil)
	w.sends("KR", 443, 900e6)
	w.scan(80)
	if len(w.told) != 0 {
		t.Errorf("an exception: %+v", w.told)
	}
}

func TestKeepsAndShares(t *testing.T) {
	dir := t.TempDir()
	w := begin(t, dir)
	w.week("NL")
	w.sends("KR", 443, 1000)
	w.Save()
	again := begin(t, dir)
	again.at = w.at.Add(time.Minute)
	if s := again.Status(); len(s.Findings) != 1 || !s.Devices[0].Known || s.Devices[0].DayBytes != 50e6 {
		t.Fatalf("%+v", s)
	}
	other := begin(t, t.TempDir())
	other.at = again.at
	other.Import(again.Export())
	if other.Digest() != again.Digest() || len(other.Status().Findings) != 1 {
		t.Error("the other member does not know the same")
	}
	if _, err := again.Accept(again.Status().Findings[0].Id); err != nil {
		t.Fatal(err)
	}
	other.Import(again.Export())
	if len(other.Status().Findings) != 0 {
		t.Error("the other member did not hear that it is normal")
	}
	if err := again.Forget(camera); err != nil || again.Status().Devices[0].Known {
		t.Error("not forgotten", err)
	}
	off := model.Config{}
	again.Follow(off, nil, nil, nil)
	if len(again.state.Devices) != 0 || again.Digest() != "" {
		t.Error("something stays in memory")
	}
	// A damaged file must not stop the firewall.
	State{Devices: map[string]*Profile{"x": nil, "y": {Days: []*Day{nil}}}}.whole()
}

func TestLearnsFromReports(t *testing.T) {
	past := report.Open(t.TempDir())
	past.Keep(90)
	now := time.Now()
	for d := 9; d > 0; d-- {
		var k report.Key
		k[report.Kind], k[report.Device], k[report.Direction], k[report.Action], k[report.Country] = report.Connections, camera, "out", "allow", "NL"
		past.Add(now.AddDate(0, 0, -d), k, report.Count{Count: 1, Sent: 80e6, Received: 1})
	}
	past.Called(camera, "camera", now)
	w := &world{Manager: New(t.TempDir()), at: now}
	w.now = func() time.Time { return w.at }
	w.Tell = func(_ netip.Addr, check, text string, quiet bool) { w.told = append(w.told, told{check, text, quiet}) }
	w.Follow(config(nil), nil, nil, past)
	d := w.Status().Devices
	if len(d) != 1 || !d[0].Known || d[0].HourBytes != 80e6 || fmt.Sprint(d[0].Countries) != "[NL]" {
		t.Fatalf("%+v", d)
	}
	w.sends("KR", 443, 1000)
	if len(w.loud()) != 1 {
		t.Errorf("%+v", w.told)
	}
	w.scan(40)
	if len(w.told) != 1 {
		t.Error("reports do not say how many devices are usual")
	}
}

func TestQuestion(t *testing.T) {
	b := []byte{0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 10, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 192, 0, 2, 11}
	if mac, from, to, ok := question(b); !ok || mac != camera || from != home || to.String() != "192.0.2.11" {
		t.Error(mac, from, to, ok)
	}
	for i := range b {
		question(b[:i])
	}
	b[27] = 10
	if _, _, _, ok := question(b); ok {
		t.Error("it only looks whether its address is free")
	}
	b[7] = 2
	if _, _, _, ok := question(b); ok {
		t.Error("an answer")
	}
}
