package clock

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ptp"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func line(body string) string {
	var sum byte
	for i := range len(body) {
		sum ^= body[i]
	}
	return fmt.Sprintf("$%s*%02X\r\n", body, sum)
}

func rmc(t time.Time, status string) string {
	return line("GNRMC," + t.Format("150405.00") + "," + status + ",5100.00,N,00400.00,E,0.0,0.0," + t.Format("020106") + ",,,A")
}

func TestSentences(t *testing.T) {
	var s sentences
	at := time.Date(2026, 12, 31, 23, 59, 58, 0, time.UTC)
	if known, timed := s.take(rmc(at, "V")); !known || timed || s.fix {
		t.Error("a receiver without satellites told the time")
	}
	if _, timed := s.take(rmc(at, "A")); !timed || !s.time.Equal(at) {
		t.Errorf("got %v", s.time)
	}
	if _, timed := s.take(rmc(at.AddDate(0, 0, -1024*7), "A")); timed || s.problem == nil {
		t.Error("a date of 19 years ago was taken")
	}
	if known, _ := s.take(strings.Replace(rmc(at, "A"), "23", "22", 1)); known {
		t.Error("a line with a mistake was taken")
	}
	s.take(line("GPGGA,235958.00,5100.00,N,00400.00,E,1,09,0.9,5.0,M,47.0,M,,"))
	s.take(line("GPGSV,3,1,11,01,40,083,46"))
	s.take(line("GLGSV,1,1,04,65,40,083,46"))
	if model.Int(s.used) != 9 || model.Int(s.view()) != 15 {
		t.Errorf("satellites: %d of %d", model.Int(s.used), model.Int(s.view()))
	}
	for _, x := range []string{"", "$", "*", "$*00", "$GPRMC*4B", "\x00\xff*\n"} {
		s.take(x)
	}
}

func TestEdges(t *testing.T) {
	second := func(n float64) time.Time {
		return time.Unix(1_800_000_000, 0).Add(time.Duration(n * float64(time.Second)))
	}
	zero := time.Unix(0, 0)
	for name, x := range map[string]struct{ steps [][2]time.Time }{
		"short pulse up":   {[][2]time.Time{{second(1), second(.1)}, {second(1), second(1.1)}, {second(2), second(1.1)}, {second(2), second(2.1)}, {second(3), second(2.1)}}},
		"short pulse down": {[][2]time.Time{{second(.1), second(1)}, {second(1.1), second(1)}, {second(1.1), second(2)}, {second(2.1), second(2)}, {second(2.1), second(3)}}},
		"one edge":         {[][2]time.Time{{second(1), zero}, {second(2), zero}, {second(3), zero}}},
	} {
		var e edges
		var got []time.Time
		for _, s := range x.steps {
			if at, ok := e.next(s[0], s[1]); ok {
				got = append(got, at)
			}
		}
		if len(got) != 2 || !got[0].Equal(second(2)) || !got[1].Equal(second(3)) {
			t.Errorf("%s: %v", name, got)
		}
	}
	var e edges
	e.next(second(1), zero)
	if _, ok := e.next(second(1.4), zero); ok {
		t.Error("noise counts as a pulse")
	}
}

// terminal returns the two ends of a serial port that is not real.
func terminal(t *testing.T) (*os.File, string) {
	t.Helper()
	p, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip("no terminals here:", err)
	}
	t.Cleanup(func() { p.Close() })
	n, err := unix.IoctlGetInt(int(p.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Skip(err)
	}
	if err := unix.IoctlSetPointerInt(int(p.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Skip(err)
	}
	return p, fmt.Sprintf("/dev/pts/%d", n)
}

// Between two reads, an unplugged port ends like a file.
func TestUnpluggedBetweenReads(t *testing.T) {
	port, path := terminal(t)
	d, err := os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	port.Close()
	if _, err := (&source{}).listen(t.Context(), d); !errors.Is(err, unix.EIO) {
		t.Errorf("got %v", err)
	}
	if err := setSpeed(d, unix.B9600); !errors.Is(err, unix.EIO) {
		t.Errorf("speed: got %v", err)
	}
}

func TestReceiver(t *testing.T) {
	port, path := terminal(t)
	dir := t.TempDir()
	hear := func(name string) *net.UnixConn {
		c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, name), Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	whole, exact := hear("time"), hear("pulse")
	m := New(false)
	s := &source{m: m, status: api.TimeReceiver{Name: "gps"}, def: render.TimeClock{Socket: dir + "/time", PulseSocket: dir + "/pulse", PulseID: "P00",
		Source: api.TimeSource{Name: "gps", Type: api.TimeSourceTypeGps, Device: &path, OffsetMs: model.Ptr(200)}}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.run(ctx); close(done) }()

	read := func(c *net.UnixConn) (time.Time, float64) {
		b := make([]byte, 100)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := c.Read(b)
		if err != nil || n != 40 {
			t.Fatal(n, err)
		}
		return time.Unix(int64(binary.NativeEndian.Uint64(b)), int64(binary.NativeEndian.Uint64(b[8:]))*1000), math.Float64frombits(binary.NativeEndian.Uint64(b[16:]))
	}
	for deadline := time.Now().Add(5 * time.Second); !s.view().Connected && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // it empties the port after it opened it
	fmt.Fprint(port, rmc(time.Now(), "V"))
	for deadline := time.Now().Add(5 * time.Second); s.view().Error == nil && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if v := s.view(); v.Working || !strings.Contains(model.Str(v.Error), "satellites") {
		t.Errorf("without satellites: %+v", v)
	}

	// The right time is an hour later than the clock of this machine.
	time.Sleep(2 * pause)
	right := time.Now().Add(time.Hour).Truncate(time.Second)
	pulse := time.Now().Add(-100 * time.Millisecond)
	s.mark(pulse)
	sent := time.Now()
	fmt.Fprint(port, rmc(right, "A"))
	time.Sleep(20 * time.Millisecond)
	fmt.Fprint(port, line("GPGGA,235958.00,5100.00,N,00400.00,E,1,09,0.9,5.0,M,47.0,M,,"))
	at, ahead := read(whole)
	if d := at.Sub(sent).Abs(); d > 100*time.Millisecond {
		t.Errorf("the sample is of %v later", d)
	}
	if want := right.Add(200 * time.Millisecond).Sub(at).Seconds(); math.Abs(ahead-want) > 1e-5 {
		t.Errorf("ahead %v, want %v", ahead, want)
	}
	at, ahead = read(exact)
	if want := right.Sub(pulse).Seconds(); at.Sub(pulse).Abs() > 2*time.Microsecond || math.Abs(ahead-want) > 1e-5 {
		t.Errorf("pulse: ahead %v, want %v", ahead, want)
	}
	if v := s.view(); !v.Working || !*v.Pulse || v.Error != nil {
		t.Errorf("with satellites: %+v", v)
	}

	port.Close() // unplugged
	for deadline := time.Now().Add(5 * time.Second); s.view().Connected && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if v := s.view(); v.Connected || v.Error == nil {
		t.Errorf("unplugged: %+v", v)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("it does not stop")
	}
}

const tracking = "%s,%s,%s,1798723421.474448216,-0.000010275,0.099572904,0.099572904,2.825,1.116,43.299,0.020000000,0.000201072,64.0,%s"

func TestStatus(t *testing.T) {
	gps := api.TimeSource{Name: "roof", Type: api.TimeSourceTypeGps, Device: model.Ptr("/dev/ttyACM0")}
	said := map[string]string{
		"tracking": fmt.Sprintf(tracking, "50303100", "P01", "1", "Normal"),
		"-N sources": "#,-,T01,0,2,17,0,-0.099566378,0.000017885,0.509999990\n#,*,P01,0,2,7,2,-0.000002251,0.099568196,0.000045178\n" +
			"^,+,ntp.example.com,1,7,377,33,0.001000000,0.001000000,0.010000000\n^,?,192.0.2.9,0,7,0,4294967295,0.000000000,0.000000000,0.000000000",
		"-n sources": "#,-,T01,0,2,17,0,-0.099566378,0.000017885,0.509999990\n#,*,P01,0,2,7,2,-0.000002251,0.099568196,0.000045178\n" +
			"^,+,192.0.2.1,1,7,377,33,0.001000000,0.001000000,0.010000000\n^,?,192.0.2.9,0,7,0,4294967295,0.000000000,0.000000000,0.000000000",
		"-N authdata": "ntp.example.com,NTS,1,15,256,40,0,0,8,100\n192.0.2.9,-,0,0,0,4294967295,0,0,0,0",
		"serverstats": "30,2,29,0,0,0,0,0",
		"-n clients":  "192.168.1.7,20,2,6,127,90,0,0,127,4294967295\n192.168.1.9,10,0,6,127,3,0,0,127,4294967295\n127.0.0.1,0,0,0,0,4294967295,9,0,1,0",
	}
	var fail error
	m := New(false)
	m.ask = func(_ context.Context, args ...string) ([][]string, error) {
		var out [][]string
		for _, l := range strings.Split(said[strings.Join(args, " ")], "\n") {
			out = append(out, strings.Split(l, ","))
		}
		return out, fail
	}
	var kinds []string
	m.publish = func(kind, _, _ string) { kinds = append(kinds, kind) }
	m.c = model.Config{TimeSources: &[]api.TimeSource{{Name: "x", Type: api.TimeSourceTypeServer}, gps},
		Zones: []api.Zone{{Name: "inside", Interfaces: []string{"eth1"}, Access: &[]api.ZoneAccess{api.ZoneAccessNtp}}}}

	st := m.Status(t.Context())
	if !st.Synchronized || model.Str(st.Source) != "roof" || model.Int(st.Stratum) != 1 || !st.Serving || *st.Requests != 30 {
		t.Errorf("%+v", st)
	}
	if *st.OffsetSeconds != 0.000010275 || math.Abs(*st.AccuracySeconds-0.010211347) > 1e-9 {
		t.Error(*st.OffsetSeconds, *st.AccuracySeconds)
	}
	if len(st.Sources) != 4 || !model.Bool(st.Sources[1].Pulse) || st.Sources[2].Answered != 8 || model.Str(st.Sources[2].Address) != "192.0.2.1" ||
		st.Sources[2].Authenticated == nil || st.Sources[3].Address != nil || st.Sources[3].LastSeconds != nil || st.Sources[3].Authenticated != nil {
		t.Errorf("%+v", st.Sources)
	}
	if len(st.Clients) != 2 || st.Clients[0].Address != "192.168.1.9" {
		t.Errorf("%+v", st.Clients)
	}

	m.since = time.Now()
	m.look(t.Context())
	if !m.follows() {
		t.Error("it follows nothing")
	}
	said["tracking"] = fmt.Sprintf(tracking, ownClock, "", "10", "Normal")
	m.look(t.Context())
	if m.follows() || len(kinds) != 0 {
		t.Error("its own clock is no source, and that is not news at once", kinds)
	}
	m.since = time.Now().Add(-m.lost)
	m.look(t.Context())
	m.look(t.Context())
	said["tracking"] = fmt.Sprintf(tracking, "50303100", "P01", "1", "Normal")
	m.look(t.Context())
	if fmt.Sprint(kinds) != "[time-down time-up]" {
		t.Error(kinds)
	}
	fail = errors.New("no")
	if st := m.Status(t.Context()); st.Answers || st.Error == nil {
		t.Errorf("%+v", st)
	}
}

func TestDevices(t *testing.T) {
	dir := t.TempDir()
	write := func(path, s string) {
		p := filepath.Join(dir, path)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(s+"\n"), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	write("class/tty/console/active", "tty0 ttyS0")
	write("class/tty/ttyS0/type", "4")
	write("class/tty/ttyS1/type", "4")
	write("class/tty/ttyS2/type", "0")
	write("class/tty/tty1/x", "")
	write("devices/usb1/product", "u-blox 7")
	write("devices/usb1/if0/x", "")
	write("class/tty/ttyACM0/x", "")
	if err := os.Symlink(dir+"/devices/usb1/if0", dir+"/class/tty/ttyACM0/device"); err != nil {
		t.Fatal(err)
	}
	write("class/pps/pps0/name", "pps@12.-1")
	write("class/ptp/ptp0/clock_name", "KVM virtual PTP")
	m := New(false)
	m.sys = dir
	var got []string
	for _, d := range m.Devices() {
		got = append(got, fmt.Sprintf("%s %s %s", d.Kind, d.Path, d.Label))
	}
	want := "gps /dev/ttyACM0 u-blox 7|gps /dev/ttyS1 Serial port|pulse /dev/pps0 pps@12.-1|clock /dev/ptp0 KVM virtual PTP"
	if s := strings.Join(got, "|"); s != want {
		t.Error(s)
	}
}

func TestQuality(t *testing.T) {
	c := model.Config{TimeSources: &[]api.TimeSource{
		{Name: "roof", Type: api.TimeSourceTypeGps}, {Name: "studio", Type: api.TimeSourceTypePtp}, {Name: "office", Type: api.TimeSourceTypeServer},
	}}
	for source, want := range map[string]ptp.Clock{
		"roof": {Source: ptp.Receiver, Accuracy: 1e-6}, "studio": {Source: ptp.Ptp, Accuracy: 1e-6}, "office": {Source: ptp.Other, Accuracy: 1e-6},
		"": {}, // follows nothing
	} {
		got := quality(c, api.TimeStatus{Synchronized: source != "", Source: &source, AccuracySeconds: model.Ptr(1e-6)})
		if got.At = (time.Time{}); got != want {
			t.Errorf("%q: %+v", source, got)
		}
	}
}
