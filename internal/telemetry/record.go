package telemetry

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The severities of syslog that are used.
const (
	critical = 2
	major    = 3
	warning  = 4
	notice   = 5
	info     = 6
)

// Field is one named value of a log entry.
type Field struct{ Key, Value string }

// Record is a log entry for other systems.
type Record struct {
	Time     time.Time
	Kind     api.LogKind
	Severity int
	Fields   []Field
}

func (r *Record) add(key, value string) {
	if value != "" {
		r.Fields = append(r.Fields, Field{key, value})
	}
}

func (r *Record) number(key string, value int) {
	if value != 0 {
		r.add(key, strconv.Itoa(value))
	}
}

// String writes the fields as key=value, with quotes where needed. A value can
// come from the outside, so it can never look like another field or line.
func (r Record) String() string {
	var b strings.Builder
	for i, f := range r.Fields {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(f.Key + "=")
		if strings.ContainsFunc(f.Value, func(c rune) bool { return c <= ' ' || c == '"' || c == '=' || c == '\\' || !unicode.IsPrint(c) }) {
			b.WriteString(strconv.Quote(f.Value))
		} else {
			b.WriteString(f.Value)
		}
	}
	return b.String()
}

func text[T ~string](v *T) string {
	if v == nil {
		return ""
	}
	return string(*v)
}

// Event sends a decision, an alert or something else from the event log.
func (m *Manager) Event(e api.Event) {
	kind := api.LogKind(e.Kind)
	if !m.wants(kind) {
		return
	}
	r := Record{Time: e.Time, Kind: kind, Severity: info}
	switch {
	case kind == api.LogKindSystem, kind == api.LogKindThreat:
		r.Severity = notice
	case kind == api.LogKindIps, kind == api.LogKindWeb, kind == api.LogKindMalware:
		r.Severity = notice
		switch text(e.Severity) {
		case string(api.IpsSeverityCritical):
			r.Severity = critical
		case string(api.IpsSeverityMajor):
			r.Severity = major
		case string(api.IpsSeverityMinor):
			r.Severity = warning
		}
	}
	r.add("action", text(e.Action))
	r.add("policy", model.Str(e.Policy))
	r.add("in", model.Str(e.In))
	r.add("out", model.Str(e.Out))
	r.add("protocol", model.Str(e.Protocol))
	r.add("source", model.Str(e.Source))
	r.number("source_port", model.Int(e.SourcePort))
	r.add("destination", model.Str(e.Destination))
	r.number("destination_port", model.Int(e.DestinationPort))
	r.add("app", model.Str(e.App))
	r.add("application", model.Str(e.Application))
	r.add("severity", text(e.Severity))
	r.add("signature_id", model.Str(e.SignatureId))
	r.add("signature", model.Str(e.Signature))
	r.add("category", model.Str(e.Category))
	r.add("service", model.Str(e.Service))
	r.add("host", model.Str(e.ServerName))
	r.add("url", model.Str(e.Url))
	r.add("request", model.Str(e.Request))
	r.add("reference", model.Str(e.Reference))
	r.add("list", model.Str(e.List))
	r.add("listed", text(e.Listed))
	r.add("keyword", model.Str(e.Keyword))
	r.add("web_filter", model.Str(e.WebFilter))
	r.add("device", model.Str(e.DeviceName))
	r.add("user", model.Str(e.User))
	r.add("country", model.Str(e.Country))
	r.add("name", model.Str(e.Name))
	r.add("text", model.Str(e.Text))
	r.add("event", model.Str(e.Event))
	m.zoned(&r)
	m.log(r)
}

// Audit sends an entry of the audit record.
func (m *Manager) Audit(e api.AuditEntry) {
	r := Record{Time: e.Time, Kind: api.LogKindAudit, Severity: notice}
	if !e.Ok {
		r.Severity = warning
	}
	r.add("user", e.User)
	r.add("token", model.Str(e.Token))
	r.add("source", model.Str(e.Address))
	r.add("action", e.Action)
	r.add("ok", fmt.Sprint(e.Ok))
	r.add("detail", model.Str(e.Detail))
	m.log(r)
}

func connectionRecord(f Flow) Record {
	r := Record{Time: f.End, Kind: api.LogKindConnection, Severity: info}
	t := f.Tuple
	r.add("policy", f.Policy)
	r.add("app", f.App)
	r.add("host", f.Host)
	r.add("in", f.In)
	r.add("out", f.Out)
	r.add("protocol", t.Name())
	r.add("source", t.Source.String())
	r.number("source_port", int(t.SourcePort))
	r.add("destination", t.Dest.String())
	r.number("destination_port", int(t.DestPort))
	r.add("bytes_sent", fmt.Sprint(f.Total[0].Bytes))
	r.add("bytes_received", fmt.Sprint(f.Total[1].Bytes))
	r.add("packets_sent", fmt.Sprint(f.Total[0].Packets))
	r.add("packets_received", fmt.Sprint(f.Total[1].Packets))
	// After the translation of addresses, answers come from another address or
	// go to another one than the connection began with.
	if n := f.Reply; n.Source.IsValid() && n.Dest.IsValid() {
		if n.Dest != t.Source || n.DestPort != t.SourcePort {
			r.add("source_nat", n.Dest.String())
			r.number("source_nat_port", int(n.DestPort))
		}
		if n.Source != t.Dest || n.SourcePort != t.DestPort {
			r.add("destination_nat", n.Source.String())
			r.number("destination_nat_port", int(n.SourcePort))
		}
	}
	r.add("began", milli(f.Began))
	r.add("seconds", fmt.Sprintf("%.1f", max(f.End.Sub(f.Began), 0).Seconds()))
	return r
}
