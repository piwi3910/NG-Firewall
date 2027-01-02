package model

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// snmpSecretRE has the characters that the configuration of snmpd can hold
// between quotes.
var snmpSecretRE = regexp.MustCompile(`^[!#-&(-\[\]-~]+$`)

// LogKinds lists what a log server gets.
func LogKinds(d api.LogServer) []api.LogKind {
	if k := List(d.Kinds); len(k) > 0 {
		return k
	}
	return []api.LogKind{api.LogKindPolicy, api.LogKindIps, api.LogKindThreat, api.LogKindWeb, api.LogKindMalware, api.LogKindSystem, api.LogKindAudit}
}

// LogFormat is how a log server gets its entries.
func LogFormat(d api.LogServer) api.LogServerFormat {
	if d.Format != nil {
		return *d.Format
	}
	return api.LogServerFormatText
}

// LogHeader is what stands before each entry.
func LogHeader(d api.LogServer) api.LogServerHeader {
	if d.Header != nil {
		return *d.Header
	}
	switch LogFormat(d) {
	case api.LogServerFormatEcs, api.LogServerFormatOcsf:
		return api.LogServerHeaderNone // programs that read JSON want nothing else
	case api.LogServerFormatCef, api.LogServerFormatLeef:
		// Microsoft and IBM show this one, with the entry right after the host.
		return api.LogServerHeaderRfc3164
	}
	return api.LogServerHeaderRfc5424
}

// LogFraming is how entries are kept apart on a connection. Splunk, Logstash and
// Filebeat split at new lines unless told otherwise.
func LogFraming(d api.LogServer) api.LogServerFraming {
	if d.Framing != nil {
		return *d.Framing
	}
	if LogFormat(d) == api.LogServerFormatText {
		return api.LogServerFramingLength
	}
	return api.LogServerFramingLine
}

// LogPort is the port of a log server.
func LogPort(d api.LogServer) int {
	if d.Port != nil {
		return *d.Port
	}
	switch d.Protocol {
	case api.LogServerProtocolUdp:
		return 514
	case api.LogServerProtocolTcp:
		return 601
	}
	return 6514
}

// FlowPort is the port of a flow collector.
func FlowPort(d api.FlowCollector) int {
	if d.Port != nil {
		return *d.Port
	}
	return 4739
}

// FollowsConnections tells whether anybody wants to know about connections.
func FollowsConnections(c Config) bool {
	if Reports(c) {
		return true
	}
	t := c.Telemetry
	if t == nil {
		return false
	}
	return slices.ContainsFunc(List(t.FlowCollectors), func(d api.FlowCollector) bool { return !Bool(d.Disabled) }) ||
		slices.ContainsFunc(List(t.LogServers), func(d api.LogServer) bool {
			return !Bool(d.Disabled) && slices.Contains(LogKinds(d), api.LogKindConnection)
		}) ||
		t.OpenTelemetry != nil && Bool(t.OpenTelemetry.Enabled) && slices.Contains(List(t.OpenTelemetry.Logs), api.LogKindConnection)
}

// SnmpOn returns the settings of SNMP when it is in use.
func SnmpOn(c Config) (api.Snmp, bool) {
	if c.Telemetry == nil || c.Telemetry.Snmp == nil || !Bool(c.Telemetry.Snmp.Enabled) {
		return api.Snmp{}, false
	}
	return *c.Telemetry.Snmp, true
}

func (v *checker) telemetry() {
	t := v.c.Telemetry
	if t == nil {
		return
	}
	host := func(path []string, h string) {
		if a, err := netip.ParseAddr(h); (err != nil || a.Zone() != "") && !HostName(h) {
			v.add(path, "%q is not a host name or IP address", h)
		}
	}
	certificate := func(path []string, s *string) {
		if Str(s) != "" {
			if _, err := Certificate(*s); err != nil {
				v.add(path, "This is not a certificate")
			}
		}
	}
	kinds := func(path []string, l *[]api.LogKind) {
		for i, k := range List(l) {
			if !k.Valid() {
				v.add(path, "%q is not a kind of log entry", k)
			} else if slices.Contains((*l)[:i], k) {
				v.add(path, "%q is listed twice", k)
			}
		}
	}
	names := func(list string, all []string) {
		for i, n := range all {
			if !nameRE.MatchString(n) {
				v.add(at("telemetry", list, n), "%q is not a valid name. %s", n, nameRule)
			}
			if slices.Contains(all[:i], n) {
				v.add(at("telemetry", list, n), "%q is used twice", n)
			}
		}
	}

	var logs, flows []string
	for _, d := range List(t.LogServers) {
		p := func(f string) []string { return at("telemetry", "logServers", d.Name, f) }
		logs = append(logs, d.Name)
		host(p("host"), d.Host)
		within(v, p("port"), d.Port, 1, 65535)
		if !d.Protocol.Valid() {
			v.add(p("protocol"), "Choose tls, tcp or udp")
		}
		if Str(d.Certificate) != "" && d.Protocol != api.LogServerProtocolTls {
			v.add(p("certificate"), "Only tls uses a certificate")
		}
		certificate(p("certificate"), d.Certificate)
		kinds(p("kinds"), d.Kinds)
		if d.Format != nil && !d.Format.Valid() {
			v.add(p("format"), "Choose text, cef, leef, splunk, ecs or ocsf")
		}
		if d.Header != nil && !d.Header.Valid() {
			v.add(p("header"), "Choose rfc5424, rfc3164 or none")
		}
		switch {
		case d.Framing == nil:
		case !d.Framing.Valid():
			v.add(p("framing"), "Choose length or line")
		case d.Protocol == api.LogServerProtocolUdp:
			v.add(p("framing"), "Udp sends each entry by itself, so leave this empty")
		}
	}
	names("logServers", logs)
	for _, d := range List(t.FlowCollectors) {
		p := func(f string) []string { return at("telemetry", "flowCollectors", d.Name, f) }
		flows = append(flows, d.Name)
		host(p("host"), d.Host)
		within(v, p("port"), d.Port, 1, 65535)
	}
	names("flowCollectors", flows)

	if o := t.OpenTelemetry; o != nil {
		p := func(f string) []string { return at("telemetry", "openTelemetry", f) }
		if s := Str(o.Url); s != "" || Bool(o.Enabled) {
			u, err := url.Parse(s)
			switch {
			case !httpURL(s) || err != nil || u.RawQuery != "" || u.Fragment != "":
				v.add(p("url"), "Give a full address, such as https://collector.example.com:4318")
			case u.User != nil:
				v.add(p("url"), "Put the user and password in the authorization setting, so they stay secret")
			case strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/v1/metrics"), strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/v1/logs"):
				v.add(p("url"), "Leave out /v1/metrics and /v1/logs. The firewall adds them")
			case u.Scheme == "http" && Str(o.Authorization) != "":
				v.add(p("url"), "Use https, because the authorization would travel unencrypted")
			}
		}
		certificate(p("certificate"), o.Certificate)
		within(v, p("intervalSeconds"), o.IntervalSeconds, 10, 3600)
		kinds(p("logs"), o.Logs)
		if Bool(o.Enabled) && Bool(o.NoMetrics) && len(List(o.Logs)) == 0 {
			v.add(p("logs"), "Choose kinds of log entries, or send measurements")
		}
	}
	v.snmp()
}

func (v *checker) snmp() {
	s := v.c.Telemetry.Snmp
	if s == nil {
		return
	}
	p := func(f ...string) []string { return append(at("telemetry", "snmp"), f...) }
	zones, addrs := map[string]api.Zone{}, map[string]api.Address{}
	for _, z := range v.c.Zones {
		zones[z.Name] = z
	}
	for _, a := range v.c.Addresses {
		addrs[a.Name] = a
	}
	refs(v, zones, "zone", List(s.Zones), p("zones"))
	refs(v, addrs, "address object", List(s.Sources), p("sources"))
	secret := func(path []string, x string, least int) {
		switch {
		case x == "" || x == SecretMask:
		case len(x) < least:
			v.add(path, "Use at least %d characters", least)
		case len(x) > 200 || !snmpSecretRE.MatchString(x):
			v.add(path, "Use letters, digits and signs, without spaces, quotes and backslashes")
		}
	}
	secret(p("community"), Str(s.Community), 1)
	var seen []string
	for _, u := range List(s.Users) {
		if !nameRE.MatchString(u.Name) {
			v.add(p("users", u.Name), "%q is not a valid name. %s", u.Name, nameRule)
		}
		if slices.Contains(seen, u.Name) {
			v.add(p("users", u.Name), "%q is used twice", u.Name)
		}
		seen = append(seen, u.Name)
		if Str(u.Password) == "" {
			v.add(p("users", u.Name, "password"), "Set a password")
		}
		secret(p("users", u.Name, "password"), Str(u.Password), 8)
		secret(p("users", u.Name, "encryptionPassword"), Str(u.EncryptionPassword), 8)
	}
	if !Bool(s.Enabled) {
		return
	}
	if len(List(s.Zones)) == 0 {
		v.add(p("zones"), "Choose the zones that may ask")
	}
	if len(seen) == 0 && Str(s.Community) == "" {
		v.add(p("users"), "Add a user, or set a community for version 2c")
	}
}
