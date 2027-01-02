package telemetry

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func start(t *testing.T, c api.Telemetry) *Manager {
	t.Helper()
	m := New()
	m.Metrics = func(context.Context) []Metric {
		return []Metric{
			{Name: "ngfw_up", Help: "Up", Samples: []Sample{{Value: 1}}},
			{Name: "ngfw_bytes_total", Help: "Bytes", Counter: true, Samples: []Sample{{Labels: []Field{{"interface", "wan0"}}, Value: 5e9}}},
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	m.Running(model.Config{System: api.System{Hostname: "fw"}, Telemetry: &c})
	m.Run(ctx)
	return m
}

func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal("timed out waiting for " + what)
}

func denied(source string) api.Event {
	action := api.EventActionDeny
	return api.Event{Time: time.Unix(1700000000, 123456000), Kind: api.EventKindPolicy, Action: &action, Policy: model.Ptr("block"), Source: &source, DestinationPort: model.Ptr(22)}
}

func port(a net.Addr) *int {
	_, p, _ := net.SplitHostPort(a.String())
	n, _ := strconv.Atoi(p)
	return &n
}

func TestLine(t *testing.T) {
	r := Record{Time: time.Unix(1700000000, 123456000), Kind: api.LogKindSystem, Severity: notice}
	r.add("name", "")
	r.add("text", "a \"quote\" x=1\nand a line")
	want := `<133>1 2023-11-14T22:13:20.123456Z fw ngfw - system - text="a \"quote\" x=1\nand a line"`
	if got := (style{origin: origin{host: "fw"}, format: api.LogServerFormatText}).entry(r); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// readFrame reads an entry with its length in front.
func readFrame(r *bufio.Reader) (string, error) {
	n, err := r.ReadString(' ')
	if err != nil {
		return "", err
	}
	size, err := strconv.Atoi(strings.TrimSpace(n))
	if err != nil {
		return "", err
	}
	b := make([]byte, size)
	_, err = io.ReadFull(r, b)
	return string(b), err
}

func TestSyslogOverTLS(t *testing.T) {
	// Only for its certificate.
	web := httptest.NewUnstartedServer(nil)
	web.StartTLS()
	defer web.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			// Each connection ends after one entry, so the next needs a new one.
			if s, err := readFrame(bufio.NewReader(c)); err == nil {
				got <- s
			}
			_ = c.Close()
		}
	}()
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}))
	d := api.LogServer{Name: "siem", Host: "127.0.0.1", Port: port(l.Addr()), Protocol: api.LogServerProtocolTls, Certificate: &cert}
	untrusted := d
	untrusted.Name, untrusted.Certificate = "untrusted", nil
	m := start(t, api.Telemetry{LogServers: &[]api.LogServer{d, untrusted}})
	m.Event(denied("192.0.2.1"))
	if s := <-got; !strings.HasPrefix(s, "<134>1 ") || !strings.HasSuffix(s, " fw ngfw - policy - action=deny policy=block source=192.0.2.1 destination_port=22") {
		t.Error(s)
	}
	until(t, "the lost connection to be noticed", func() bool { return m.Status()[0].Error != nil })
	m.Audit(api.AuditEntry{User: "admin", Action: "Commit", Ok: true})
	if s := <-got; !strings.Contains(s, " audit - user=admin action=Commit ok=true") {
		t.Error(s)
	}
	until(t, "a refused certificate", func() bool {
		st := m.Status()[1]
		return st.Name == "untrusted" && st.State == api.TelemetryStatusStateFault && st.Sent == 0
	})
}

// A server that chooses nothing gets blocked threats too.
func TestThreat(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m := start(t, api.Telemetry{LogServers: &[]api.LogServer{{Name: "siem", Host: "127.0.0.1", Port: port(l.LocalAddr()), Protocol: api.LogServerProtocolUdp}}})
	e := denied("203.0.113.9")
	e.Kind, e.Policy = api.EventKindThreat, nil
	e.List, e.Listed = model.Ptr("spamhaus"), model.Ptr(api.EventListedSource)
	m.Event(e)
	b := make([]byte, 2000)
	_ = l.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, _, err := l.ReadFrom(b)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b[:n]); !strings.HasPrefix(s, "<133>1 ") || !strings.HasSuffix(s, " threat - action=deny source=203.0.113.9 destination_port=22 list=spamhaus listed=source") {
		t.Error(s)
	}
}

func TestNothingWaits(t *testing.T) {
	m := start(t, api.Telemetry{LogServers: &[]api.LogServer{{Name: "away", Host: "127.0.0.1", Port: model.Ptr(1), Protocol: api.LogServerProtocolTcp}}})
	for range keepLogs + 50 {
		m.Event(denied("192.0.2.1"))
	}
	if st := m.Status()[0]; st.Lost < 40 || st.Sent != 0 {
		t.Errorf("%+v", st)
	}
	m.Running(model.Config{})
	if len(m.Status()) != 0 {
		t.Error("still running")
	}
}

func TestUnchangedDestinationsGoOn(t *testing.T) {
	c := api.Telemetry{FlowCollectors: &[]api.FlowCollector{}, LogServers: &[]api.LogServer{{Name: "a", Host: "127.0.0.1", Protocol: api.LogServerProtocolUdp}}}
	m := start(t, c)
	before := m.sinks["log a"]
	c.LogServers = &[]api.LogServer{{Name: "a", Host: "127.0.0.1", Protocol: api.LogServerProtocolUdp}, {Name: "b", Host: "127.0.0.1", Protocol: api.LogServerProtocolUdp}}
	m.Running(model.Config{System: api.System{Hostname: "fw"}, Telemetry: &c})
	if m.sinks["log a"] != before || m.sinks["log b"] == nil {
		t.Error("the unchanged destination was started again")
	}
	m.Running(model.Config{System: api.System{Hostname: "renamed"}, Telemetry: &c})
	if m.sinks["log a"] == before {
		t.Error("the new host name is not used")
	}
}

func TestOpenTelemetry(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	fail := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer key" || !json.Valid(b) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/otlp/v1/logs" && fail {
			fail = false
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		got[r.URL.Path] = string(b)
	}))
	defer srv.Close()
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	m := start(t, api.Telemetry{OpenTelemetry: &api.OpenTelemetry{
		Enabled: model.Ptr(true), Url: model.Ptr(srv.URL + "/otlp/"), Certificate: &cert, Authorization: model.Ptr("Bearer key"), Logs: &[]api.LogKind{api.LogKindPolicy},
	}})
	m.Event(denied("192.0.2.1"))
	m.Audit(api.AuditEntry{User: "admin"}) // not asked for
	until(t, "both to arrive", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 2 })
	mu.Lock()
	defer mu.Unlock()
	for path, parts := range map[string][]string{
		"/otlp/v1/metrics": {`"name":"ngfw_bytes_total"`, `"isMonotonic":true`, `"aggregationTemporality":2`, `"asDouble":5000000000`, `"startTimeUnixNano":"1`, `"key":"interface","value":{"stringValue":"wan0"}`, `"gauge":`},
		"/otlp/v1/logs":    {`"timeUnixNano":"1700000000123456000"`, `"severityNumber":9`, `"key":"policy","value":{"stringValue":"block"}`, `"key":"host.name","value":{"stringValue":"fw"}`},
	} {
		for _, p := range parts {
			if !strings.Contains(got[path], p) {
				t.Errorf("%s misses %s: %s", path, p, got[path])
			}
		}
	}
	if strings.Contains(got["/otlp/v1/logs"], "admin") {
		t.Error("sent a kind that was not asked for")
	}
}

func TestText(t *testing.T) {
	got := Text([]Metric{
		{Name: "a_total", Help: "A", Counter: true, Samples: []Sample{{Labels: []Field{{"x", `q"\`}, {"y", "z"}}, Value: 12345678901}}},
		{Name: "none", Help: "Without values"},
		{Name: "b", Help: "B", Samples: []Sample{{Value: 0.5}}},
	})
	want := "# HELP a_total A\n# TYPE a_total counter\na_total{x=\"q\\\"\\\\\",y=\"z\"} 1.2345678901e+10\n# HELP b B\n# TYPE b gauge\nb 0.5\n"
	if got != want {
		t.Errorf("got %s", got)
	}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func conn(id uint32, sent, received uint64) entry {
	return entry{
		orig:  Tuple{6, addr("192.168.1.10"), addr("198.51.100.7"), 40000, 443},
		reply: Tuple{6, addr("198.51.100.7"), addr("203.0.113.2"), 443, 51000},
		id:    id, start: time.Unix(1700000000, 0),
		counts: [2]Count{{sent / 100, sent}, {received / 100, received}},
	}
}

func TestTracker(t *testing.T) {
	var got []Flow
	tr := &tracker{conns: map[key]*known{}, emit: func(f Flow) { got = append(got, f) },
		owner: func(Tuple) Owner { return Owner{Policy: "web", In: "lan0", Out: "wan0", App: "youtube"} }}
	at := func(s int64) time.Time { return time.Unix(1700000000+s, 0) }
	round := func(s int64, es ...entry) {
		tr.round++
		for _, e := range es {
			tr.see(e, at(s), false)
		}
		tr.forget()
	}
	round(10, conn(1, 1000, 5000)) // from before we were asked
	if len(got) != 0 {
		t.Fatalf("reported old traffic: %+v", got)
	}
	round(70, conn(1, 1500, 9000))
	round(130, conn(1, 1500, 9000)) // idle
	tr.see(conn(1, 1700, 9000), at(150), true)
	tr.see(conn(2, 300, 0), at(160), true) // began and ended between two rounds
	if len(got) != 3 {
		t.Fatalf("%d flows: %+v", len(got), got)
	}
	a, b, c := got[0], got[1], got[2]
	if a.Delta != [2]Count{{5, 500}, {40, 4000}} || a.Ended || a.Start != at(10) || a.End != at(70) || a.Policy != "web" || a.App != "youtube" {
		t.Errorf("%+v", a)
	}
	if b.Delta[0].Bytes != 200 || b.Total[0].Bytes != 1700 || !b.Ended || b.Start != at(130) || b.Began != at(0) {
		t.Errorf("%+v", b)
	}
	if c.Delta[0].Bytes != 300 || c.Start != at(0) || len(tr.conns) != 0 {
		t.Errorf("%+v", c)
	}
	round(190, conn(3, 100, 100))
	round(250)
	if len(tr.conns) != 1 {
		t.Error("forgot a connection whose end may still be waiting")
	}
	if round(310); len(tr.conns) != 0 {
		t.Error("remembers a connection that is gone")
	}
}

// collector reads IPFIX by its templates, as a real one does.
type collector struct {
	fields  map[uint16][][2]uint16
	records []map[uint16][]byte
	next    uint32
}

func (c *collector) read(t *testing.T, b []byte) {
	t.Helper()
	be := binary.BigEndian
	if be.Uint16(b) != 10 || int(be.Uint16(b[2:])) != len(b) || be.Uint32(b[8:]) != c.next {
		t.Fatalf("bad header % x, expected number %d", b[:16], c.next)
	}
	for b = b[16:]; len(b) > 0; {
		id, set := be.Uint16(b), b[4:be.Uint16(b[2:])]
		b = b[be.Uint16(b[2:]):]
		if id == 2 {
			for len(set) > 0 {
				tid, n := be.Uint16(set), int(be.Uint16(set[2:]))
				set = set[4:]
				c.fields[tid] = nil
				for range n {
					c.fields[tid] = append(c.fields[tid], [2]uint16{be.Uint16(set), be.Uint16(set[2:])})
					set = set[4:]
				}
			}
			continue
		}
		for len(set) > 0 {
			r := map[uint16][]byte{}
			for _, f := range c.fields[id] {
				r[f[0]], set = set[:f[1]], set[f[1]:]
			}
			c.records = append(c.records, r)
			c.next++
		}
	}
}

func TestIPFIX(t *testing.T) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := &sink{flows: make(chan Flow, keepFlows)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ipfix(ctx, s, api.FlowCollector{Host: "127.0.0.1", Port: port(l.LocalAddr())})
	e := conn(1, 1500, 9000)
	f := Flow{Tuple: e.orig, Reply: e.reply, In: "lo", Start: time.UnixMilli(1700000000001), End: time.UnixMilli(1700000060002), Delta: e.counts, Ended: true}
	six := Flow{Tuple: Tuple{17, addr("2001:db8::1"), addr("2001:db8::2"), 5000, 53}, Reply: Tuple{17, addr("2001:db8::2"), addr("2001:db8::1"), 53, 5000}, Delta: [2]Count{{1, 80}}}
	for range 40 { // more than one packet
		s.flows <- f
	}
	s.flows <- six
	c := &collector{fields: map[uint16][][2]uint16{}}
	buf := make([]byte, 65536)
	for len(c.records) < 81 {
		_ = l.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := l.ReadFrom(buf)
		if err != nil {
			t.Fatal(err, len(c.records))
		}
		if n > maxPacket {
			t.Errorf("a packet of %d bytes", n)
		}
		c.read(t, append([]byte(nil), buf[:n]...))
	}
	num := func(r map[uint16][]byte, id uint16) (n uint64) {
		for _, x := range r[id] {
			n = n<<8 | uint64(x)
		}
		return n
	}
	ip := func(r map[uint16][]byte, id uint16) string { a, _ := netip.AddrFromSlice(r[id]); return a.String() }
	up, down := c.records[0], c.records[1]
	if ip(up, 8) != "192.168.1.10" || ip(up, 12) != "198.51.100.7" || num(up, 7) != 40000 || num(up, 11) != 443 || num(up, 4) != 6 ||
		ip(up, 225) != "203.0.113.2" || num(up, 227) != 51000 || ip(up, 226) != "198.51.100.7" || num(up, 10) == 0 || num(up, 14) != 0 ||
		num(up, 1) != 1500 || num(up, 2) != 15 || num(up, 152) != 1700000000001 || num(up, 153) != 1700000060002 || num(up, 136) != 3 {
		t.Errorf("sent: %v", up)
	}
	if ip(down, 8) != "198.51.100.7" || ip(down, 12) != "192.168.1.10" || num(down, 7) != 443 || num(down, 1) != 9000 || num(down, 14) == 0 {
		t.Errorf("received: %v", down)
	}
	found := false
	for _, r := range c.records {
		if r[27] != nil {
			found = ip(r, 27) == "2001:db8::1" && num(r, 11) == 53 && num(r, 136) == 2
		}
	}
	if !found {
		t.Error("the IPv6 flow is missing or wrong")
	}
}
