package telemetry

import (
	"bufio"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// samples has an entry of every kind, made the way the firewall makes them.
func samples(t *testing.T) []Record {
	t.Helper()
	m := New()
	m.zones = map[string]string{"lan0": "inside", "wan0": "outside"}
	all := make(chan Record, 100)
	m.sinks["all"] = &sink{logs: all, kinds: []api.LogKind{"policy", "ips", "threat", "web", "system", "audit", "connection", "malware"}}
	at := time.Unix(1700000000, 123456000)
	ptr := model.Ptr[string]
	conn := func(kind api.EventKind, action api.EventAction, src, dst string) api.Event {
		return api.Event{Time: at, Kind: kind, Action: &action, In: ptr("lan0"), Out: ptr("wan0"), Protocol: ptr("tcp"), Source: &src, SourcePort: model.Ptr(50000), Destination: &dst, DestinationPort: model.Ptr(443)}
	}
	e := conn("policy", "allow", "192.168.1.10", "198.51.100.7")
	e.Policy, e.App, e.Application = ptr("inside-to-internet"), ptr("youtube"), ptr("tls")
	m.Event(e)
	e = conn("policy", "deny", "2001:db8::10", "2001:db8:1::1")
	e.Policy = ptr("a|b=c\\d \"q\"")
	m.Event(e)
	m.Event(conn("policy", "reject", "192.168.1.10", "198.51.100.7"))
	m.Event(conn("policy", "continue", "192.168.1.10", "198.51.100.7"))
	e = conn("ips", "block", "198.51.100.7", "192.168.1.10")
	e.Policy, e.Signature, e.SignatureId, e.Category, e.Severity = ptr("web"), ptr("ET MALWARE Test | x"), ptr("2010935"), ptr("A Network Trojan was detected"), model.Ptr(api.IpsSeverityCritical)
	m.Event(e)
	e.Action, e.Severity = model.Ptr(api.EventActionAlert), model.Ptr(api.IpsSeverityMinor)
	m.Event(e)
	e = conn("threat", "block", "192.168.1.10", "203.0.113.66")
	e.List, e.Listed = ptr("spamhaus"), model.Ptr(api.EventListedDestination)
	m.Event(e)
	m.Event(api.Event{Time: at, Kind: "web", Action: model.Ptr(api.EventActionBlock), Source: ptr("203.0.113.9"), ServerName: ptr("shop.example.com"), Service: ptr("shop"), Request: ptr("GET /a=b\n|c"),
		Reference: ptr("abc123"), Signature: ptr("SQL Injection Attack"), SignatureId: ptr("942100"), Category: ptr("sqli"), Severity: model.Ptr(api.IpsSeverityMajor)})
	m.Event(api.Event{Time: at, Kind: "system", Event: ptr("firewall-offline"), Name: ptr("branch"), Text: ptr("The firewall branch has lost its connection")})
	m.Audit(api.AuditEntry{Time: at, User: "admin", Action: "Sign in", Address: ptr("192.168.1.10"), Ok: true})
	m.Audit(api.AuditEntry{Time: at, User: "admin", Action: "Sign in", Address: ptr("2001:db8::5"), Detail: ptr("The password is wrong"), Ok: false})
	m.Audit(api.AuditEntry{Time: at, User: "admin", Action: "Sign out", Address: ptr("192.168.1.10"), Ok: true})
	m.Audit(api.AuditEntry{Time: at, User: "root", Action: "Put the draft in force", Detail: ptr("set dns domain \"x\"\nset ntp"), Ok: true})
	a, p := netip.MustParseAddr, uint16(443)
	m.flow(Flow{Tuple: Tuple{6, a("192.168.1.10"), a("198.51.100.7"), 50000, p}, Reply: Tuple{6, a("198.51.100.7"), a("203.0.113.2"), p, 61000},
		Policy: "inside-to-internet", App: "youtube", In: "lan0", Out: "wan0", Began: at.Add(-90 * time.Second), End: at, Ended: true,
		Total: [2]Count{{10, 1000}, {20, 5_000_000_000}}})
	e = conn("malware", "block", "192.168.1.10", "198.51.100.7")
	e.Policy, e.Signature, e.Severity, e.Url = ptr("inside-to-internet"), ptr("Win.Test.EICAR_HDB-1"), model.Ptr(api.IpsSeverityMajor), ptr("https://site.test/a.zip")
	m.Event(e)
	close(all)
	var out []Record
	for r := range all {
		out = append(out, r)
	}
	if len(out) != 15 {
		t.Fatalf("%d entries", len(out))
	}
	return out
}

var testOrigin = origin{"fw1", "1.2.3"}

func written(t *testing.T, f func(Record, origin) string) []string {
	t.Helper()
	var out []string
	for _, r := range samples(t) {
		s := f(r, testOrigin)
		if strings.ContainsAny(s, "\r\n") {
			t.Errorf("an entry has more than one line: %q", s)
		}
		out = append(out, s)
	}
	return out
}

func same(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("\ngot  %s\nwant %s", got, want)
	}
}

func TestCEF(t *testing.T) {
	l := written(t, cef)
	same(t, l[0], `CEF:0|Kuvryn Guard|Kuvryn Guard|1.2.3|policy-allow|Connection allowed by policy|2|rt=1700000000123 dvchost=fw1 cat=policy src=192.168.1.10 dst=198.51.100.7 spt=50000 dpt=443 proto=tcp app=tls deviceInboundInterface=lan0 deviceOutboundInterface=wan0 act=allow msg=Connection allowed by policy cs1=inside-to-internet cs1Label=Policy cs2=inside cs2Label=Source zone cs3=outside cs3Label=Destination zone cs4=youtube cs4Label=App`)
	for i, part := range map[int]string{
		1:  `c6a2=2001:db8::10 c6a2Label=Source IPv6 Address c6a3=2001:db8:1::1 c6a3Label=Destination IPv6 Address`,
		4:  `|ips-2010935|ET MALWARE Test \| x|10|`,
		6:  `NGFirewallList=spamhaus NGFirewallListed=destination`,
		7:  `requestMethod=GET request=/a\=b |c`,
		10: `|audit-sign-in-failed|Sign-in failed|6|`,
		12: `outcome=success msg=Put the draft in force: set dns domain "x" set ntp`,
		13: `sourceTranslatedAddress=203.0.113.2 sourceTranslatedPort=61000`,
	} {
		if !strings.Contains(l[i], part) {
			t.Errorf("%s\nis not in %s", part, l[i])
		}
	}
	if s := l[1]; !strings.Contains(s, `cs1=a|b\=c\\d "q" cs1Label`) || strings.Contains(s, " src=") {
		t.Error(s)
	}
	if s := l[13]; !strings.Contains(s, " out=1000 in=5000000000 start=1699999910123 end=1700000000123 ") {
		t.Error(s)
	}
}

func TestLEEF(t *testing.T) {
	l := written(t, leef)
	same(t, l[0], strings.ReplaceAll(`LEEF:1.0|Kuvryn Guard|Kuvryn Guard|1.2.3|policy-allow|devTime=2023-11-14T22:13:20.123+0000;devTimeFormat=yyyy-MM-dd'T'HH:mm:ss.SSSZ;cat=policy;sev=2;src=192.168.1.10;dst=198.51.100.7;srcPort=50000;dstPort=443;proto=tcp;policy=inside-to-internet;msg=Connection allowed by policy;action=allow;in=lan0;out=wan0;app=youtube;application=tls;in_zone=inside;out_zone=outside`, ";", "\t"))
	// A key twice would leave it to QRadar which one counts.
	for _, s := range l {
		seen := map[string]bool{}
		for _, f := range strings.Split(s[strings.LastIndex(s[:strings.Index(s, "devTime=")], "|")+1:], "\t") {
			k, _, ok := strings.Cut(f, "=")
			if !ok || seen[k] {
				t.Errorf("%q in %q", f, s)
			}
			seen[k] = true
		}
	}
}

func TestSplunk(t *testing.T) {
	l := written(t, splunk)
	same(t, l[0], `vendor_product="Kuvryn Guard" dvc="fw1" type="policy" event_id="policy-allow" severity_id="2" action="allowed" vendor_action="allow" src="192.168.1.10" dest="198.51.100.7" src_port="50000" dest_port="443" transport="tcp" src_interface="lan0" dest_interface="wan0" src_zone="inside" dest_zone="outside" rule="inside-to-internet" app="youtube" application="tls"`)
	for i, part := range map[int]string{
		1:  `rule="a|b=c\\d \"q\""`,
		4:  `action="blocked" vendor_action="block" severity="critical" ids_type="network"`,
		7:  `dest="shop.example.com" http_method="GET" url="shop.example.com/a=b |c"`,
		9:  `action="success" app="ngfw" dest="fw1" src="192.168.1.10"`,
		12: `action="modified" status="success" change_type="firewall"`,
		13: `action="teardown"`,
		14: `action="blocked" vendor_action="block" severity="high" ids_type="network"`,
	} {
		if !strings.Contains(l[i], part) {
			t.Errorf("%s\nis not in %s", part, l[i])
		}
	}
}

func at(t *testing.T, line string, path ...string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(line), &v); err != nil {
		t.Fatal(err)
	}
	for _, k := range path {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

func TestECS(t *testing.T) {
	l := written(t, ecs)
	for _, c := range []struct {
		n    int
		want any
		path string
	}{
		{0, "2023-11-14T22:13:20.123456Z", "@timestamp"}, {0, "192.168.1.10", "source.ip"}, {0, 443.0, "destination.port"}, {0, "inside", "observer.ingress.zone"},
		{0, "inside-to-internet", "rule.name"}, {0, "youtube", "network.application"}, {0, "tls", "network.protocol"}, {0, "allow", "event.action"},
		{1, "ipv6", "network.type"}, {4, "2010935", "rule.id"}, {4, "web", "ngfw.policy"}, {4, "alert", "event.kind"},
		{6, "spamhaus", "ngfw.list"}, {7, "/a=b\n|c", "url.path"}, {10, "failure", "event.outcome"},
		{13, 5e9, "destination.bytes"}, {13, 9e10, "event.duration"}, {13, "203.0.113.2", "source.nat.ip"}, {13, 5000001000.0, "network.bytes"},
		{14, "Win.Test.EICAR_HDB-1", "rule.name"}, {14, "https://site.test/a.zip", "url.original"}, {14, "malware-found", "event.code"},
	} {
		if got := at(t, l[c.n], strings.Split(c.path, ".")...); got != c.want {
			t.Errorf("%d %s is %v, not %v", c.n, c.path, got, c.want)
		}
	}
}

func TestOCSF(t *testing.T) {
	l := written(t, ocsf)
	for _, c := range []struct {
		n    int
		want any
		path string
	}{
		{0, 400101.0, "type_uid"}, {0, 1.0, "disposition_id"}, {1, 400105.0, "type_uid"}, {2, 25.0, "disposition_id"}, {3, 17.0, "disposition_id"},
		{4, 200401.0, "type_uid"}, {4, 5.0, "severity_id"}, {8, 0.0, "class_uid"}, {8, "firewall-offline", "unmapped.event"},
		{9, 300201.0, "type_uid"}, {10, "Failure", "status"}, {11, 300202.0, "type_uid"}, {12, 600399.0, "type_uid"}, {12, "console", "src_endpoint.name"},
		{13, 400102.0, "type_uid"}, {13, 90000.0, "duration"}, {13, 5e9, "traffic.bytes_in"}, {13, "203.0.113.2", "unmapped.source_nat"},
		{14, 200401.0, "type_uid"}, {14, "Win.Test.EICAR_HDB-1", "unmapped.signature"}, {14, "https://site.test/a.zip", "unmapped.url"},
	} {
		if got := at(t, l[c.n], strings.Split(c.path, ".")...); got != c.want {
			t.Errorf("%d %s is %v, not %v", c.n, c.path, got, c.want)
		}
	}
}

func TestHeadersAndFraming(t *testing.T) {
	r := Record{Time: time.Unix(1700000000, 0), Kind: api.LogKindSystem, Severity: notice, Fields: []Field{{"text", "hi"}}}
	d := api.LogServer{Protocol: api.LogServerProtocolTls}
	s := styleOf(d, testOrigin)
	same(t, s.frame(s.entry(r)), "62 <133>1 2023-11-14T22:13:20.000000Z fw1 ngfw - system - text=hi")
	d.Header = model.Ptr(api.LogServerHeaderRfc3164)
	d.Framing = model.Ptr(api.LogServerFramingLine)
	s = styleOf(d, testOrigin)
	same(t, s.frame(s.entry(r)), "<133>"+r.Time.Local().Format("Jan _2 15:04:05")+" fw1 text=hi\n")
	for f, start := range map[api.LogServerFormat]string{"cef": "<133>Nov 1", "leef": "<133>Nov 1", "splunk": "<133>1 ", "ecs": "{", "ocsf": "{"} {
		s = styleOf(api.LogServer{Format: &f}, testOrigin)
		if e := s.frame(s.entry(r)); !strings.HasPrefix(e, start) || !strings.HasSuffix(e, "\n") {
			t.Errorf("%s: %q", f, e)
		}
	}
}

// A server that wants lines gets one entry per line, also after a break.
func TestLinesOverTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f := api.LogServerFormatEcs
	m := start(t, api.Telemetry{LogServers: &[]api.LogServer{{Name: "siem", Host: "127.0.0.1", Port: port(l.Addr()), Protocol: api.LogServerProtocolTcp, Format: &f}}})
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m.Event(denied("192.0.2.1"))
	m.Event(denied("192.0.2.2"))
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	sc := bufio.NewScanner(c)
	for _, want := range []string{"192.0.2.1", "192.0.2.2"} {
		if !sc.Scan() || at(t, sc.Text(), "source", "ip") != want {
			t.Fatalf("%q %v", sc.Text(), sc.Err())
		}
	}
}
