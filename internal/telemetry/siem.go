package telemetry

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// maker and product name this firewall in every format. Saved searches and the
// rules of a SIEM look for them, so they never change.
const (
	maker   = "Kuvryn Guard"
	product = "Kuvryn Guard"
)

// origin is the firewall that an entry comes from.
type origin struct{ host, version string }

// style is how one log server wants its entries.
type style struct {
	origin
	format api.LogServerFormat
	header api.LogServerHeader
	lines  bool // entries end with a new line, instead of beginning with their length
}

func styleOf(d api.LogServer, from origin) style {
	return style{origin: from, format: model.LogFormat(d), header: model.LogHeader(d), lines: model.LogFraming(d) == api.LogServerFramingLine}
}

// entry writes r for the server, without what separates it from the next.
func (s style) entry(r Record) string {
	body := r.String()
	switch s.format {
	case api.LogServerFormatCef:
		body = cef(r, s.origin)
	case api.LogServerFormatLeef:
		body = leef(r, s.origin)
	case api.LogServerFormatSplunk:
		body = splunk(r, s.origin)
	case api.LogServerFormatEcs:
		body = ecs(r, s.origin)
	case api.LogServerFormatOcsf:
		body = ocsf(r, s.origin)
	}
	switch s.header {
	case api.LogServerHeaderNone:
		return body
	case api.LogServerHeaderRfc3164:
		return fmt.Sprintf("<%d>%s %s %s", local0*8+r.Severity, r.Time.Local().Format("Jan _2 15:04:05"), s.host, body)
	}
	return fmt.Sprintf("<%d>1 %s %s ngfw - %s - %s", local0*8+r.Severity, r.Time.UTC().Format("2006-01-02T15:04:05.000000Z"), s.host, r.Kind, body)
}

// frame adds what separates entries on a connection.
func (s style) frame(entry string) string {
	if s.lines {
		return entry + "\n" // no format leaves a new line in an entry
	}
	return strconv.Itoa(len(entry)) + " " + entry
}

func (r Record) get(key string) string {
	for _, f := range r.Fields {
		if f.Key == key {
			return f.Value
		}
	}
	return ""
}

// signIn tells whether an audit entry is about somebody signing in.
func (r Record) signIn() bool {
	return r.Kind == api.LogKindAudit && strings.HasPrefix(r.get("action"), "Sign in")
}

func (r Record) stopped() bool {
	switch r.get("action") {
	case "deny", "reject", "block":
		return true
	}
	return false
}

// id is the fixed identifier of this kind of entry. Rules in a SIEM are tied to
// it, so an identifier that was released never changes.
func (r Record) id() string {
	switch r.Kind {
	case api.LogKindPolicy:
		return "policy-" + r.get("action")
	case api.LogKindConnection:
		return "connection-end"
	case api.LogKindThreat:
		return "threat-blocked"
	case api.LogKindMalware:
		return "malware-found"
	case api.LogKindIps, api.LogKindWeb:
		if s := r.get("signature_id"); s != "" {
			return string(r.Kind) + "-" + s
		}
	case api.LogKindSystem:
		if s := r.get("event"); s != "" {
			return "system-" + s
		}
	case api.LogKindAudit:
		switch {
		case r.signIn() && r.get("ok") == "true":
			return "audit-sign-in"
		case r.signIn():
			return "audit-sign-in-failed"
		case r.get("action") == "Sign out":
			return "audit-sign-out"
		}
		return "audit-action"
	}
	return string(r.Kind)
}

// title says in a few words what happened. It is the same for all entries with
// one identifier.
func (r Record) title() string {
	switch r.Kind {
	case api.LogKindPolicy:
		switch r.get("action") {
		case "allow":
			return "Connection allowed by policy"
		case "deny":
			return "Connection denied by policy"
		case "reject":
			return "Connection rejected by policy"
		}
		return "Connection logged by policy"
	case api.LogKindConnection:
		return "Connection ended"
	case api.LogKindThreat:
		return "Traffic with a listed address blocked"
	case api.LogKindMalware:
		return "Malware in a download"
	case api.LogKindIps:
		if s := r.get("signature"); s != "" {
			return s
		}
		return "Intrusion prevention alert"
	case api.LogKindWeb:
		if s := r.get("signature"); s != "" {
			return s
		}
		return "Suspicious web request"
	case api.LogKindAudit:
		switch r.id() {
		case "audit-sign-in":
			return "Sign-in"
		case "audit-sign-in-failed":
			return "Sign-in failed"
		case "audit-sign-out":
			return "Sign-out"
		}
		return "Administrator action"
	}
	if s := r.get("event"); s != "" {
		return "System event: " + strings.ReplaceAll(s, "-", " ")
	}
	return "System event"
}

// message is a sentence for a person, where the entry has one.
func (r Record) message() string {
	switch r.Kind {
	case api.LogKindSystem:
		return r.get("text")
	case api.LogKindAudit:
		if d := r.get("detail"); d != "" {
			return r.get("action") + ": " + d
		}
		return r.get("action")
	}
	return r.title()
}

// score is the severity from 0 to 10, where 10 is the worst.
func (r Record) score() int {
	switch r.Severity {
	case critical:
		return 10
	case major:
		return 8
	case warning:
		return 6
	case notice:
		return 4
	}
	return 2
}

// pairs collects fields in the names of one format.
type pairs struct {
	list []Field
	used map[string]bool
}

func (p *pairs) put(key, value string) {
	if value != "" {
		p.list = append(p.list, Field{key, value})
	}
}

// take moves fields of r to their new names.
func (p *pairs) take(r Record, names ...string) {
	for i := 0; i < len(names); i += 2 {
		p.skip(names[i])
		p.put(names[i+1], r.get(names[i]))
	}
}

func (p *pairs) skip(keys ...string) {
	if p.used == nil {
		p.used = map[string]bool{}
	}
	for _, k := range keys {
		p.used[k] = true
	}
}

// rest calls f for the fields that have no name of their own in the format, so
// nothing is ever left out.
func (p *pairs) rest(r Record, f func(key, value string)) {
	for _, x := range r.Fields {
		if !p.used[x.Key] {
			f(x.Key, x.Value)
		}
	}
}

func camel(key string) string {
	var b strings.Builder
	for _, w := range strings.Split(key, "_") {
		if w != "" {
			b.WriteString(strings.ToUpper(w[:1]) + w[1:])
		}
	}
	return b.String()
}

func milli(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }

func isIPv6(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Unmap().Is6()
}

// visible replaces characters that cannot be shown, such as a new line, which
// would end an entry early.
func visible(s string) string {
	return strings.Map(func(c rune) rune {
		if c != ' ' && !unicode.IsPrint(c) {
			return ' '
		}
		return c
	}, strings.ToValidUTF8(s, "\uFFFD"))
}

var (
	cefHeader = strings.NewReplacer(`\`, `\\`, `|`, `\|`)
	cefValue  = strings.NewReplacer(`\`, `\\`, `=`, `\=`)
)

// cef writes the Common Event Format of ArcSight, which Microsoft Sentinel
// reads too. What has no key in its dictionary gets one with our name in front,
// as the standard asks.
func cef(r Record, from origin) string {
	var p pairs
	p.put("rt", milli(r.Time))
	p.put("dvchost", from.host)
	p.put("cat", string(r.Kind))
	// The dictionary has IPv4 only for src and dst, and own keys for IPv6.
	for _, a := range [][3]string{{"source", "src", "c6a2"}, {"destination", "dst", "c6a3"}} {
		v := r.get(a[0])
		p.skip(a[0])
		if !isIPv6(v) {
			p.put(a[1], v)
			continue
		}
		p.put(a[2], v)
		p.put(a[2]+"Label", strings.ToUpper(a[0][:1])+a[0][1:]+" IPv6 Address")
	}
	p.take(r, "source_port", "spt", "destination_port", "dpt", "protocol", "proto", "application", "app",
		"source_nat", "sourceTranslatedAddress", "source_nat_port", "sourceTranslatedPort",
		"destination_nat", "destinationTranslatedAddress", "destination_nat_port", "destinationTranslatedPort",
		"in", "deviceInboundInterface", "out", "deviceOutboundInterface",
		"user", "suser", "device", "shost", "host", "dhost",
		// Sentinel shows out as SentBytes and in as ReceivedBytes.
		"bytes_sent", "out", "bytes_received", "in")
	p.skip("began")
	if r.Kind == api.LogKindConnection {
		p.put("start", r.get("began"))
		p.put("end", milli(r.Time))
	}
	if r.Kind == api.LogKindAudit {
		p.skip("ok", "action", "detail")
		p.put("act", r.get("action"))
		p.put("outcome", outcome(r))
	} else {
		p.take(r, "action", "act")
	}
	if m, path, ok := strings.Cut(r.get("request"), " "); ok {
		p.put("requestMethod", m)
		p.put("request", path)
		p.skip("request")
	}
	p.take(r, "url", "request")
	p.skip("text")
	p.put("msg", r.message())
	for i, c := range [][2]string{{"policy", "Policy"}, {"in_zone", "Source zone"}, {"out_zone", "Destination zone"}, {"app", "App"}, {"category", "Category"}, {"keyword", "Keyword"}} {
		p.skip(c[0])
		if v := r.get(c[0]); v != "" {
			p.put(fmt.Sprintf("cs%d", i+1), v)
			p.put(fmt.Sprintf("cs%dLabel", i+1), c[1])
		}
	}
	p.rest(r, func(k, v string) { p.put("NGFirewall"+camel(k), v) })

	var b strings.Builder
	b.WriteString("CEF:0")
	for _, h := range []string{maker, product, from.version, r.id(), r.title()} {
		b.WriteString("|" + cefHeader.Replace(visible(h)))
	}
	fmt.Fprintf(&b, "|%d|", r.score())
	for i, f := range p.list {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(f.Key + "=" + cefValue.Replace(visible(f.Value)))
	}
	return b.String()
}

func outcome(r Record) string {
	if r.get("ok") == "true" {
		return "success"
	}
	return "failure"
}

// leef writes the Log Event Extended Format of IBM QRadar. Version 1.0 has tabs
// between the fields, and nothing a value could hold can look like one.
func leef(r Record, from origin) string {
	var p pairs
	p.put("devTime", r.Time.UTC().Format("2006-01-02T15:04:05.000-0700"))
	p.put("devTimeFormat", "yyyy-MM-dd'T'HH:mm:ss.SSSZ")
	p.put("cat", string(r.Kind))
	p.put("sev", strconv.Itoa(r.score()))
	p.take(r, "source", "src", "destination", "dst", "source_port", "srcPort", "destination_port", "dstPort", "protocol", "proto",
		"source_nat", "srcPostNAT", "source_nat_port", "srcPostNATPort", "destination_nat", "dstPostNAT", "destination_nat_port", "dstPostNATPort",
		"user", "usrName", "device", "identHostName", "policy", "policy",
		"bytes_sent", "srcBytes", "bytes_received", "dstBytes", "packets_sent", "srcPackets", "packets_received", "dstPackets")
	if r.Kind == api.LogKindAudit {
		p.skip("ok")
		p.put("outcome", outcome(r))
	}
	if r.Kind == api.LogKindWeb {
		if _, path, ok := strings.Cut(r.get("request"), " "); ok {
			p.put("url", r.get("host")+path)
		}
	}
	p.skip("began", "severity", "text")
	p.put("msg", r.message())
	p.rest(r, p.put)

	var b strings.Builder
	b.WriteString("LEEF:1.0")
	for _, h := range []string{maker, product, from.version, r.id()} {
		b.WriteString("|" + strings.ReplaceAll(visible(h), "|", "/"))
	}
	b.WriteByte('|')
	for i, f := range p.list {
		if i > 0 {
			b.WriteByte('\t')
		}
		b.WriteString(f.Key + "=" + visible(f.Value))
	}
	return b.String()
}

// splunk writes key="value" with the field names of Splunk's Common Information
// Model. The add-on in integrations/splunk adds the tags that its data models
// look for.
func splunk(r Record, from origin) string {
	var p pairs
	p.put("vendor_product", product)
	p.put("dvc", from.host)
	p.put("type", string(r.Kind))
	p.put("event_id", r.id())
	p.put("severity_id", strconv.Itoa(r.score()))
	action := r.get("action")
	switch {
	case r.signIn():
		p.put("action", outcome(r))
		p.put("app", "ngfw")
		p.put("dest", from.host)
	case r.Kind == api.LogKindAudit:
		p.put("action", "modified")
		p.put("status", outcome(r))
		p.put("change_type", "firewall")
		p.put("object_category", "configuration")
		p.put("object", from.host)
		p.put("command", action)
		p.put("dest", from.host)
	case r.Kind == api.LogKindConnection:
		p.put("action", "teardown")
	case action != "":
		p.put("action", map[bool]string{true: "blocked", false: "allowed"}[r.stopped()])
		p.put("vendor_action", action)
	}
	p.skip("action", "ok", "severity", "began", "text")
	switch r.Kind {
	case api.LogKindIps, api.LogKindWeb, api.LogKindThreat, api.LogKindMalware:
		p.put("severity", splunkSeverity(r))
		p.put("ids_type", "network")
		if r.get("signature") == "" {
			p.put("signature", r.title())
		}
	}
	p.take(r, "source", "src", "destination", "dest", "source_port", "src_port", "destination_port", "dest_port", "protocol", "transport",
		"source_nat", "src_translated_ip", "source_nat_port", "src_translated_port", "destination_nat", "dest_translated_ip", "destination_nat_port", "dest_translated_port",
		"in", "src_interface", "out", "dest_interface", "in_zone", "src_zone", "out_zone", "dest_zone", "policy", "rule",
		"device", "src_host", "host", "dest_host",
		"bytes_sent", "bytes_out", "bytes_received", "bytes_in", "packets_sent", "packets_out", "packets_received", "packets_in", "seconds", "duration",
		"signature_id", "signature_id", "detail", "result")
	if !r.signIn() {
		app := r.get("app")
		if app == "" {
			app = r.get("application")
		}
		p.put("app", app)
	}
	p.skip("app")
	if r.Kind == api.LogKindWeb {
		p.put("dest", r.get("host")) // the address is not known, and the data models want something here
	}
	if r.Kind == api.LogKindConnection {
		p.put("bytes", sum(r, "bytes_sent", "bytes_received"))
		p.put("packets", sum(r, "packets_sent", "packets_received"))
	}
	if m, path, ok := strings.Cut(r.get("request"), " "); ok {
		p.put("http_method", m)
		p.put("url", r.get("host")+path)
		p.skip("request")
	}
	p.rest(r, p.put)
	if r.Kind == api.LogKindSystem {
		p.put("body", r.message())
	}

	var b strings.Builder
	for i, f := range p.list {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(f.Key + `="` + splunkValue.Replace(visible(f.Value)) + `"`)
	}
	return b.String()
}

var splunkValue = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

func splunkSeverity(r Record) string {
	switch r.Severity {
	case critical:
		return "critical"
	case major:
		return "high"
	case warning:
		return "medium"
	case notice:
		return "low"
	}
	return "informational"
}

func sum(r Record, a, b string) string {
	x, _ := strconv.ParseInt(r.get(a), 10, 64)
	y, _ := strconv.ParseInt(r.get(b), 10, 64)
	return strconv.FormatInt(x+y, 10)
}
