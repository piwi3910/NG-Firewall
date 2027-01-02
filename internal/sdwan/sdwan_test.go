package sdwan

import (
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func filled(rtt ...time.Duration) *probe {
	p := newProbe()
	for i, d := range rtt {
		p.result(d*time.Millisecond, time.Unix(int64(i), 0), 3)
	}
	return p
}

func TestProbe(t *testing.T) {
	p := filled(10, 12, 10, -1, 10, 12)
	m := p.measure()
	if m.State != api.SdwanMeasureStateUp || m.Latency != 10.8 || m.Jitter != 2 && m.Jitter != 1.5 || m.Loss != 16.7 {
		t.Errorf("got %+v", m)
	}
	for i, want := range []api.SdwanMeasureState{"up", "up", "down"} {
		if p.result(-1, time.Unix(10, 0), 3); p.state != want {
			t.Errorf("after %d lost: %s", i+1, p.state)
		}
	}
	for i, want := range []api.SdwanMeasureState{"down", "down", "up"} {
		if p.result(5, time.Unix(11, 0), 3); p.state != want {
			t.Errorf("after %d answers: %s", i+1, p.state)
		}
	}
	if p := filled(-1, -1, -1); p.state != api.SdwanMeasureStateDown {
		t.Error("a line that never answered is not down")
	}
	// One of two targets is enough.
	if m := best([]Measure{filled(-1, -1, -1).measure(), filled(5).measure()}); m.State != api.SdwanMeasureStateUp {
		t.Errorf("got %+v", m)
	}
}

func TestChoose(t *testing.T) {
	a, b := target{line: "a"}, target{line: "b"}
	ways := []candidate{{a, 1}, {b, 3}}
	limit := 100
	h := chooser{now: time.Unix(1000, 0), memory: newMemory(), measures: map[target]Measure{},
		qualities: map[string]api.SdwanQuality{"voice": {LatencyMs: &limit}}}
	set := func(latencyA, latencyB float64) {
		h.measures[a] = Measure{State: api.SdwanMeasureStateUp, Results: 60, Latency: latencyA}
		h.measures[b] = Measure{State: api.SdwanMeasureStateUp, Results: 60, Latency: latencyB}
	}
	pick := func(prefer api.PolicyRoutePrefer, quality string) string {
		got, good := h.choose(string(prefer)+quality, ways, prefer, quality)
		s := ""
		for _, c := range got {
			s += c.line
		}
		if !good {
			s += "!"
		}
		return s
	}
	expect := func(got, want, why string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: got %q, want %q", why, got, want)
		}
	}
	expect(pick("order", "voice"), "a", "nothing measured")
	set(20, 10)
	expect(pick("order", ""), "a", "the first")
	expect(pick("latency", ""), "b", "the fastest")
	set(9, 10)
	expect(pick("latency", ""), "b", "a small advantage")
	set(5, 10)
	expect(pick("latency", ""), "a", "a clear advantage")
	expect(pick("share", ""), "ab", "both")
	set(150, 10)
	expect(pick("order", "voice"), "b", "the first is too slow")
	expect(pick("share", "voice"), "b", "only the good one")
	set(20, 10)
	expect(pick("order", "voice"), "b", "only just good again")
	h.now = h.now.Add(recovery)
	expect(pick("order", "voice"), "a", "good for a while")
	set(150, 150)
	h.measures[a] = Measure{State: api.SdwanMeasureStateUp, Results: 60, Latency: 150, Loss: 30}
	expect(pick("order", "voice"), "b!", "none is good")
	h.measures[b] = Measure{State: api.SdwanMeasureStateDown}
	expect(pick("order", "voice"), "a!", "a bad one is better than none")
	h.measures[a] = Measure{State: api.SdwanMeasureStateDown}
	expect(pick("order", ""), "!", "all down")
}

// Before the first answers, traffic takes the first line it is meant for.
func TestStart(t *testing.T) {
	yes, order := true, []string{"b", "a"}
	c := model.Config{
		Sdwan:        &api.Sdwan{Lines: &[]api.SdwanLine{{Name: "a", Interface: "eth0"}, {Name: "b", Interface: "eth1"}}},
		PolicyRoutes: &[]api.PolicyRoute{{Name: "safe", From: "inside", Lines: &order, Strict: &yes}, {Name: "easy", From: "inside", Lines: &order}},
	}
	at := func(state api.SdwanMeasureState) map[string]string {
		h := chooser{now: time.Unix(1000, 0), memory: newMemory(), measures: map[target]Measure{{line: "a"}: {State: state}, {line: "b"}: {State: state}}}
		out := map[string]string{}
		for name, x := range h.decide(c).steering.Routes {
			for _, w := range x.Internet4 {
				out[name] += w.Line
			}
		}
		return out
	}
	if got := at(api.SdwanMeasureStateWaiting); got["safe"] != "b" || got["easy"] != "b" {
		t.Errorf("nothing measured yet: %v", got)
	}
	if got := at(api.SdwanMeasureStateDown); got["safe"] != "b" || got["easy"] != "" {
		t.Errorf("all lines down: %v", got)
	}
}

// A gateway outside the network of its interface needs a word for the kernel.
func TestGatewayOutsideNetwork(t *testing.T) {
	rs, err := parseRoutes([]byte(`[{"type":"1","dst":"default","gateway":"172.31.1.1","dev":"eth0","table":"20004","flags":["onlink"]}]`))
	if err != nil || len(rs) != 1 {
		t.Fatal(rs, err)
	}
	if got := rs[0].args(); got != "unicast default via 172.31.1.1 dev eth0 onlink table 20004 metric 0" {
		t.Error(got)
	}
}

func TestSiteThatIsNotInTheList(t *testing.T) {
	m := New(false)
	m.c = model.Config{Sdwan: &api.Sdwan{Name: model.Ptr("dubai")}}
	if s := m.Status(); s.Error == nil {
		t.Error("nobody hears why there are no tunnels")
	}
}
