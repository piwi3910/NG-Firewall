package quarantine

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

type rules = []api.QuarantineRule

func withRules(l ...api.QuarantineRule) model.Config {
	c := config()
	c.Quarantine.Rules = &l
	return c
}

func rule(name string, action api.QuarantineAction, t ...api.QuarantineTrigger) api.QuarantineRule {
	return api.QuarantineRule{Name: name, Action: action, Triggers: t}
}

func (w *world) attack(t *testing.T, from netip.Addr, s api.IpsSeverity) {
	t.Helper()
	w.see(t, api.EventKindIps, from, s, api.EventActionBlock)
}

// The rules that quarantine begins with act on what is certain, ask about what
// is likely, and only tell about the rest.
func TestStarterRules(t *testing.T) {
	c := config()
	c.Quarantine = &api.Quarantine{Enabled: model.Ptr(true)}
	model.StartQuarantine(model.Config{Zones: c.Zones}, &c, "ann", macB, time.Now())
	w := start(t, t.TempDir(), c)

	w.attack(t, first, api.IpsSeverityMajor)
	w.attack(t, first, api.IpsSeverityMajor)
	if s := w.Status(); len(s.Devices)+len(s.Waiting) != 0 {
		t.Fatalf("two attacks are not three: %+v", s)
	}
	w.attack(t, first, api.IpsSeverityMajor)
	s := w.Status()
	if len(s.Devices) != 0 || len(s.Waiting) != 1 || model.Str(s.Waiting[0].Rule) != "repeated-attacks" || strings.Contains(w.nft, macA) {
		t.Fatalf("after three: %+v\n%s", s, w.nft)
	}
	w.attack(t, first, api.IpsSeverityMajor)
	if n := strings.Count(w.kinds(), "quarantine-approval"); n != 1 {
		t.Errorf("asked %d times", n)
	}
	w.attack(t, first, api.IpsSeverityCritical)
	if s := w.Status(); len(s.Devices) != 1 || len(s.Waiting) != 0 || s.Devices[0].Action != api.QuarantineActionIsolate {
		t.Errorf("a critical attack waits for nobody: %+v", s)
	}
	// The device that quarantine was turned on with.
	w.attack(t, second, api.IpsSeverityCritical)
	if s := w.Status(); len(s.Devices) != 1 || !strings.HasSuffix(w.kinds(), "quarantine-alert") {
		t.Errorf("%s, %+v", w.kinds(), s.Devices)
	}
	p := w.Preview(w.c)
	if p.Detections != 6 || len(p.Devices) != 3 {
		t.Fatalf("%+v", p)
	}
	for _, d := range p.Devices {
		if d.Device == macB && (d.Action != api.QuarantineActionAlert || !strings.Contains(model.Str(d.LimitedBy), "administrator")) {
			t.Errorf("%+v", d)
		}
	}
	for _, r := range w.Status().Rules {
		if r.Name == "critical-attacks" && (r.Matches != 2 || r.Devices != 2 || r.Last == nil) {
			t.Errorf("%+v", r)
		}
	}
}

func TestMalwareRestricts(t *testing.T) {
	w := start(t, t.TempDir(), withRules(rule("malware", api.QuarantineActionRestrict, api.QuarantineTriggerMalware), rule("attacks", api.QuarantineActionDisconnect, api.QuarantineTriggerAttack)))
	w.see(t, api.EventKindMalware, first, "", api.EventActionBlock)
	if s := w.Status().Devices; len(s) != 1 || s[0].Action != api.QuarantineActionRestrict || !strings.Contains(w.nft, "restricted_mac { "+macA) {
		t.Fatalf("%+v\n%s", s, w.nft)
	}
	if _, internet := w.Which(w.c, macA, first, outside); !internet {
		t.Error("the policy test does not know that the internet stays open")
	}
	w.cut = nil
	w.attack(t, first, api.IpsSeverityCritical)
	if s := w.Status().Devices; len(s) != 1 || s[0].Action != api.QuarantineActionDisconnect || len(w.cut) == 0 || strings.Contains(w.nft, "restricted_mac { "+macA) {
		t.Errorf("something worse: %+v\n%s", s, w.nft)
	}
	w.see(t, api.EventKindMalware, first, "", api.EventActionBlock)
	if s := w.Status().Devices; s[0].Action != api.QuarantineActionDisconnect {
		t.Error("something less bad made it weaker")
	}
}

func TestApproval(t *testing.T) {
	r := rule("ask", api.QuarantineActionIsolate, api.QuarantineTriggerAttack)
	r.Approval, r.Minutes = model.Ptr(true), model.Ptr(30)
	w := start(t, t.TempDir(), withRules(r))
	w.attack(t, first, api.IpsSeverityCritical)
	if _, err := w.Approve(t.Context(), macB, "ann"); err == nil {
		t.Error("approved nothing")
	}
	d, err := w.Approve(t.Context(), first.String(), "ann")
	if left := time.Until(d.Until); err != nil || model.Str(d.By) != "ann" || left > 30*time.Minute || left < 29*time.Minute || !strings.Contains(w.nft, macA) {
		t.Errorf("%+v %v\n%s", d, err, w.nft)
	}
	d, err = w.Change(t.Context(), macA, model.Ptr(120), api.QuarantineActionRestrict, "bob")
	if err != nil || time.Until(d.Until) < 119*time.Minute || d.Action != api.QuarantineActionRestrict {
		t.Errorf("%+v %v", d, err)
	}

	w.attack(t, second, api.IpsSeverityCritical)
	if err := w.Release(t.Context(), macB, "ann"); err != nil {
		t.Fatal(err)
	}
	w.attack(t, second, api.IpsSeverityCritical)
	if s := w.Status(); len(s.Waiting) != 0 || len(s.Devices) != 1 {
		t.Errorf("asks again after a decline: %+v", s)
	}
	h := w.History(macB)
	if len(h) != 1 || h[0].Outcome != api.QuarantinePeriodOutcomeDeclined || model.Str(h[0].EndedBy) != "ann" {
		t.Errorf("%+v", h)
	}
	if h := w.History(""); len(h) != 2 {
		t.Errorf("%+v", h)
	}
}

func TestOverrides(t *testing.T) {
	c := withRules(rule("attacks", api.QuarantineActionIsolate, api.QuarantineTriggerAttack), rule("threats", api.QuarantineActionIsolate, api.QuarantineTriggerThreat))
	c.Quarantine.Overrides = &[]api.QuarantineOverride{
		{Name: "phone", Devices: []string{macA}, Rules: &[]string{"attacks"}, Action: api.QuarantineOverrideActionExempt},
		{Name: "over", Devices: []string{"boss"}, Action: api.QuarantineOverrideActionExempt, Until: model.Ptr(time.Now().Add(-time.Minute))},
	}
	w := start(t, t.TempDir(), c)
	w.attack(t, first, api.IpsSeverityCritical)
	if k := w.kinds(); k != "attack" {
		t.Errorf("exempt, and still: %s", k)
	}
	w.attack(t, second, api.IpsSeverityCritical)
	w.see(t, api.EventKindThreat, first, "", api.EventActionDeny)
	if s := w.Status().Devices; len(s) != 2 {
		t.Errorf("an override that is over or about another rule holds: %+v", s)
	}

	// The override names the IPv4 address, and the attack uses the other one.
	c = withRules(rule("attacks", api.QuarantineActionIsolate, api.QuarantineTriggerAttack))
	c.Quarantine.Overrides = &[]api.QuarantineOverride{{Name: "phone", Devices: []string{first.String()}, Action: api.QuarantineOverrideActionAlert}}
	w = start(t, t.TempDir(), c)
	w.attack(t, six, api.IpsSeverityCritical)
	if s := w.Status().Devices; len(s) != 0 || w.kinds() != "attack quarantine-alert" {
		t.Errorf("%s %+v", w.kinds(), s)
	}
}

func TestInfrastructureAndMonitor(t *testing.T) {
	c := withRules(rule("attacks", api.QuarantineActionIsolate, api.QuarantineTriggerAttack))
	w := start(t, t.TempDir(), c)
	w.Infrastructure = func(model.Config) []Protected { return []Protected{{Addr: first, Role: "DNS server"}} }
	w.attack(t, first, api.IpsSeverityCritical)
	if s := w.Status(); len(s.Devices) != 0 || len(s.Protected) != 1 || !strings.Contains(w.events[1].Text, "DNS server") {
		t.Errorf("%+v %+v", s, w.events)
	}
	if _, err := w.Add(t.Context(), first.String(), nil, "", "", "ann"); err != nil {
		t.Errorf("a person may: %v", err)
	}
	c.Quarantine.Monitor = model.Ptr(true)
	w = start(t, t.TempDir(), c)
	w.attack(t, first, api.IpsSeverityCritical)
	if s := w.Status(); len(s.Devices) != 0 || !s.Monitor || w.kinds() != "attack quarantine-alert" {
		t.Errorf("%s %+v", w.kinds(), s)
	}
}

func TestGrows(t *testing.T) {
	r := rule("x", api.QuarantineActionIsolate, api.QuarantineTriggerAttack)
	r.Minutes, r.Escalate = model.Ptr(60), model.Ptr(true)
	for n, want := range map[int]time.Duration{0: time.Hour, 1: 2 * time.Hour, 3: 8 * time.Hour, 50: longest} {
		if got := duration(api.Quarantine{}, r, n); got != want {
			t.Errorf("after %d times: %v", n, got)
		}
	}
	w := start(t, t.TempDir(), withRules(r))
	w.attack(t, first, api.IpsSeverityCritical)
	d := w.state[macA]
	d.Since, d.Until, d.Changed = d.Since.Add(-5*time.Hour), d.Until.Add(-5*time.Hour), d.Changed.Add(-5*time.Hour)
	w.state[macA] = d
	w.attack(t, first, api.IpsSeverityCritical)
	s := w.Status().Devices
	if len(s) != 1 || time.Until(s[0].Until) < 119*time.Minute || model.Int(s[0].Earlier) != 1 {
		t.Errorf("%+v", s)
	}
	if h := w.History(macA); len(h) != 2 || h[1].Outcome != api.QuarantinePeriodOutcomeExpired {
		t.Errorf("%+v", h)
	}
}

// What was seen is still known after a restart.
func TestSightingsStay(t *testing.T) {
	dir := t.TempDir()
	c := config()
	c.Quarantine = nil
	w := start(t, dir, c)
	w.attack(t, first, api.IpsSeverityCritical)
	w.saveSightings(true)
	again := start(t, dir, c)
	if p := again.Preview(withRules(rule("x", api.QuarantineActionIsolate, api.QuarantineTriggerAttack))); len(p.Devices) != 1 || p.Detections != 1 {
		t.Errorf("%+v", p)
	}
}

func TestNotice(t *testing.T) {
	c := withRules(rule("attacks", api.QuarantineActionIsolate, api.QuarantineTriggerAttack))
	c.Quarantine.NoticeText = model.Ptr("Call <IT>")
	w := start(t, t.TempDir(), c)
	ask := func(from netip.Addr) (int, string) {
		r := httptest.NewRequest("GET", "http://example.com/x", nil)
		r.RemoteAddr = netip.AddrPortFrom(from, 1234).String()
		out := httptest.NewRecorder()
		w.notice(out, r)
		b, _ := io.ReadAll(out.Result().Body)
		return out.Code, string(b)
	}
	if code, _ := ask(first); code != http.StatusServiceUnavailable {
		t.Errorf("a device that is not isolated gets %d", code)
	}
	w.attack(t, first, api.IpsSeverityCritical)
	// Why is for the administrator only.
	if code, body := ask(first); code != 200 || !strings.Contains(body, "Call &lt;IT&gt;") || !strings.Contains(body, macA) || strings.Contains(body, "Bad thing") {
		t.Errorf("%d %s", code, body)
	}
}
