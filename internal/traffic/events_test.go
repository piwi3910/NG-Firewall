package traffic

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/malware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// packet makes a TCP packet from 10.0.0.2:1000 to 192.0.2.1:80.
func packet() []byte {
	b := make([]byte, 24)
	b[0], b[9] = 0x45, 6
	copy(b[12:], []byte{10, 0, 0, 2, 192, 0, 2, 1})
	binary.BigEndian.PutUint16(b[20:], 1000)
	binary.BigEndian.PutUint16(b[22:], 80)
	return b
}

func TestAlertNamesThePolicy(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	report := func(prefix string) {
		l.packet(append(attribute(attrPrefix, append([]byte(prefix), 0)), attribute(attrPayload, packet())...), map[uint32]string{})
	}
	report("I web allow") // only tells whose connection it is
	if got := l.Find(Query{Limit: 10}); len(got) != 0 {
		t.Fatalf("listed: %+v", got)
	}
	// The alert is about an answer, so the addresses are the other way around.
	e, c, ok := l.alert([]byte(`{"timestamp":"2026-12-30T12:00:00.000001+0000","event_type":"alert","src_ip":"192.0.2.1","src_port":80,"dest_ip":"10.0.0.2","dest_port":1000,"proto":"TCP","app_proto":"http",
		"alert":{"action":"blocked","signature_id":7,"signature":"Bad","category":"Trojan","severity":3,"metadata":{"signature_severity":["Critical"]}}}`))
	if !ok || !l.explain(&e, c) {
		t.Fatal("no policy found")
	}
	l.Add(e)
	report("L - deny")
	got := l.Find(Query{Limit: 10})
	if len(got) != 2 || got[0].Policy != nil || *got[0].Action != api.EventActionDeny {
		t.Fatalf("got %+v", got)
	}
	a := got[1]
	if model.Str(a.Policy) != "web" || *a.Action != api.EventActionBlock || *a.Severity != api.IpsSeverityCritical || model.Str(a.SignatureId) != "7" {
		t.Errorf("alert: %+v", a)
	}
	if s := l.Find(Query{Search: "bad", Limit: 10}); len(s) != 1 || s[0].Id != a.Id {
		t.Errorf("search: %+v", s)
	}
	if s := l.Find(Query{After: a.Id, Limit: 10}); len(s) != 1 || s[0].Id != got[0].Id {
		t.Errorf("after: %+v", s)
	}
}

func TestLogContinuesAfterRestart(t *testing.T) {
	dir := t.TempDir()
	l, _ := Open(dir)
	l.Add(api.Event{Kind: api.EventKindSystem, Text: model.Ptr("one")})
	l.Flush()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.Add(api.Event{Kind: api.EventKindSystem, Text: model.Ptr("two")})
	got := l.Find(Query{Limit: 10})
	if len(got) != 2 || got[0].Id != 2 || model.Str(got[1].Text) != "one" {
		t.Errorf("got %+v", got)
	}
}

func TestParseSurvivesNonsense(t *testing.T) {
	full := packet()
	for i := range full {
		parse(full[:i])
	}
	parse([]byte{0x4f, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})
}

func TestLogWaitsForDecryption(t *testing.T) {
	l, _ := Open(t.TempDir())
	first := append(attribute(attrPrefix, []byte("D open allow\x00")), attribute(attrPayload, packet())...)
	report := decrypt.Report{Source: "10.0.0.2", SourcePort: 1000, Dest: "192.0.2.1", DestPort: 80, Host: "site.test", Result: api.DecryptionResultDecrypted}
	l.packet(first, map[uint32]string{})
	if got := l.Find(Query{Limit: 10}); len(got) != 0 {
		t.Fatalf("written before the proxy decided: %+v", got)
	}
	l.Decrypted(report)
	got := l.Find(Query{Limit: 10, Search: "site.test"})
	if len(got) != 1 || *got[0].Decryption != api.DecryptionResultDecrypted || *got[0].Action != api.EventActionAllow || *got[0].Policy != "open" {
		t.Fatalf("got %+v", got)
	}

	// An alert can come while the proxy still has to tell, also of a
	// connection that is not listed.
	l, _ = Open(t.TempDir())
	l.packet(append(attribute(attrPrefix, []byte("d open allow\x00")), attribute(attrPayload, packet())...), map[uint32]string{})
	alert, c, _ := l.alert([]byte(`{"event_type":"alert","src_ip":"192.0.2.1","src_port":80,"dest_ip":"10.0.0.2","dest_port":1000,"proto":"TCP","alert":{"action":"blocked","signature_id":7}}`))
	if !l.explain(&alert, c) {
		t.Fatal("no policy found")
	}
	l.finish(alert, c)
	if got := l.Find(Query{Limit: 10}); len(got) != 0 {
		t.Fatalf("an alert did not wait: %+v", got)
	}
	l.Decrypted(report)
	if got := l.Find(Query{Limit: 10}); len(got) != 1 || got[0].Kind != api.EventKindIps || got[0].Decryption == nil || *got[0].Policy != "open" {
		t.Fatalf("got %+v", got)
	}

	// Where the app decides, the proxy tells the policy, and whether to list it.
	for _, log := range []bool{true, false} {
		l, _ = Open(t.TempDir())
		l.packet(append(attribute(attrPrefix, []byte("A - allow\x00")), attribute(attrPayload, packet())...), map[uint32]string{})
		r := report
		r.Result, r.App, r.Decision = "", "ssh", &decrypt.Decision{Policy: "no-ssh", Action: api.PolicyActionDeny, Log: log}
		l.Decrypted(r)
		got := l.Find(Query{Limit: 10})
		if !log && len(got) != 0 || log && (len(got) != 1 || model.Str(got[0].Policy) != "no-ssh" || *got[0].Action != api.EventActionDeny || model.Str(got[0].App) != "ssh" || got[0].Decryption != nil) {
			t.Fatalf("log %v: got %+v", log, got)
		}
		if o, _ := l.owner(c); o.policy != "no-ssh" || o.app != "ssh" {
			t.Fatalf("alerts get %+v", o)
		}
	}

	// The proxy can be faster than the kernel. A connection it stopped was not allowed.
	l, _ = Open(t.TempDir())
	report.Result, report.Reason = api.DecryptionResultStopped, "why"
	l.Decrypted(report)
	l.packet(first, map[uint32]string{})
	if got := l.Find(Query{Limit: 10}); len(got) != 1 || *got[0].Action != api.EventActionDeny || *got[0].DecryptionReason != "why" {
		t.Fatalf("got %+v", got)
	}
}

// A small file with malware can arrive before the kernel names the policy.
func TestMalwareWaitsForPolicy(t *testing.T) {
	l, _ := Open(t.TempDir())
	told := make(chan api.Event, 1)
	l.Malware = func(e api.Event) { told <- e }
	found := decrypt.Report{Source: "10.0.0.2", SourcePort: 1000, Dest: "192.0.2.1", DestPort: 80, Found: &malware.Finding{Name: "Test.Bad", URL: "http://site.test/bad", Stopped: true}}
	l.Decrypted(found)
	l.packet(append(attribute(attrPrefix, []byte("d open allow\x00")), attribute(attrPayload, packet())...), map[uint32]string{})
	select {
	case e := <-told:
		if model.Str(e.Policy) != "open" || *e.Action != api.EventActionBlock || model.Str(e.Signature) != "Test.Bad" {
			t.Errorf("got %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing written")
	}
	// Now the policy is known, so nothing has to wait.
	l.Decrypted(found)
	if len(told) != 1 {
		t.Error("the second file waits")
	}
}
