package telemetry

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// object is a JSON object that leaves out what is not known.
type object map[string]any

// put sets a value below a path of names, unless it is empty.
func (o object) put(value any, path ...string) {
	switch v := value.(type) {
	case string:
		if v == "" {
			return
		}
		value = strings.ToValidUTF8(v, "\uFFFD")
	case object:
		if len(v) == 0 {
			return
		}
	case nil:
		return
	}
	for _, k := range path[:len(path)-1] {
		next, ok := o[k].(object)
		if !ok {
			next = object{}
			o[k] = next
		}
		o = next
	}
	o[path[len(path)-1]] = value
}

func (o object) String() string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(o)
	return strings.TrimRight(b.String(), "\n")
}

// whole returns a field as a number, or nil, which put leaves out.
func whole(r Record, key string) any {
	n, err := strconv.ParseInt(r.get(key), 10, 64)
	if err != nil {
		return nil
	}
	return n
}

func clock(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z") }

func seconds(r Record) (float64, bool) {
	s, err := strconv.ParseFloat(r.get("seconds"), 64)
	return s, err == nil
}

// ecsVersion is the version of the Elastic Common Schema that the names are from.
const ecsVersion = "9.2.0"

// ecs writes JSON with the names of the Elastic Common Schema. What it has no
// name for goes below ngfw.
func ecs(r Record, from origin) string {
	o := object{}
	o.put(r.Time.UTC().Format("2006-01-02T15:04:05.000000Z"), "@timestamp")
	o.put(ecsVersion, "ecs", "version")
	o.put(r.message(), "message")
	o.put(map[int]string{critical: "critical", major: "error", warning: "warning", notice: "notice", info: "informational"}[r.Severity], "log", "level")

	kind, category, typ := "event", []string{"network"}, []string{"connection"}
	allowed := "allowed"
	if r.stopped() {
		allowed = "denied"
	}
	switch r.Kind {
	case api.LogKindPolicy:
		if r.get("action") == "continue" {
			allowed = "info"
		}
		typ = append(typ, allowed)
	case api.LogKindConnection:
		typ = append(typ, "end")
	case api.LogKindIps, api.LogKindThreat:
		kind, category, typ = "alert", []string{"intrusion_detection", "network"}, []string{allowed}
	case api.LogKindWeb:
		kind, category, typ = "alert", []string{"intrusion_detection", "web"}, []string{"info"}
		if r.stopped() {
			typ = []string{"info", "denied"}
			category = []string{"intrusion_detection", "web", "network"}
		}
	case api.LogKindMalware:
		kind, category, typ = "alert", []string{"malware", "network"}, []string{"info", allowed}
	case api.LogKindSystem:
		category, typ = []string{"host"}, []string{"info"}
	case api.LogKindAudit:
		category, typ = []string{"configuration"}, []string{"change"}
		if r.signIn() {
			category, typ = []string{"authentication"}, []string{"start"}
		} else if r.get("action") == "Sign out" {
			category, typ = []string{"authentication"}, []string{"end"}
		}
		o.put(outcome(r), "event", "outcome")
	}
	o.put(kind, "event", "kind")
	o.put(category, "event", "category")
	o.put(typ, "event", "type")
	o.put("ngfw", "event", "module")
	o.put("ngfw."+string(r.Kind), "event", "dataset")
	o.put("ngfw", "event", "provider")
	o.put(r.id(), "event", "code")
	o.put(r.score(), "event", "severity")

	o.put("firewall", "observer", "type")
	o.put(maker, "observer", "vendor")
	o.put(product, "observer", "product")
	o.put(from.version, "observer", "version")
	o.put(from.host, "observer", "name")
	o.put(from.host, "observer", "hostname")

	names := map[string][]string{
		"in": {"observer", "ingress", "interface", "name"}, "in_zone": {"observer", "ingress", "zone"},
		"out": {"observer", "egress", "interface", "name"}, "out_zone": {"observer", "egress", "zone"},
		"protocol": {"network", "transport"}, "application": {"network", "protocol"}, "app": {"network", "application"},
		"host": {"destination", "domain"}, "device": {"source", "domain"},
		"user": {"user", "name"}, "policy": {"rule", "name"}, "category": {"rule", "category"}, "signature": {"rule", "name"}, "signature_id": {"rule", "id"},
	}
	switch r.Kind {
	case api.LogKindIps, api.LogKindWeb, api.LogKindMalware:
		// The rule is the signature. The policy only let the connection through.
		names["policy"] = []string{"ngfw", "policy"}
	}
	numbers := map[string][]string{
		"source_port": {"source", "port"}, "destination_port": {"destination", "port"},
		"source_nat_port": {"source", "nat", "port"}, "destination_nat_port": {"destination", "nat", "port"},
		"bytes_sent": {"source", "bytes"}, "bytes_received": {"destination", "bytes"},
		"packets_sent": {"source", "packets"}, "packets_received": {"destination", "packets"},
	}
	for _, f := range r.Fields {
		switch f.Key {
		case "source", "destination":
			o.put(f.Value, f.Key, "ip")
			o.put(f.Value, f.Key, "address")
		case "source_nat":
			o.put(f.Value, "source", "nat", "ip")
		case "destination_nat":
			o.put(f.Value, "destination", "nat", "ip")
		case "action":
			o.put(f.Value, "event", "action")
		case "detail":
			o.put(f.Value, "event", "reason")
		case "request":
			m, path, _ := strings.Cut(f.Value, " ")
			o.put(m, "http", "request", "method")
			o.put(path, "url", "path")
			o.put(r.get("host"), "url", "domain")
		case "url":
			o.put(f.Value, "url", "original")
		case "text", "ok", "began", "seconds": // elsewhere
		default:
			if p := names[f.Key]; p != nil {
				o.put(f.Value, p...)
			} else if p := numbers[f.Key]; p != nil {
				o.put(whole(r, f.Key), p...)
			} else {
				o.put(f.Value, "ngfw", f.Key)
			}
		}
	}
	if a := r.get("source"); a != "" && r.Kind != api.LogKindAudit {
		o.put(map[bool]string{true: "ipv6", false: "ipv4"}[isIPv6(a)], "network", "type")
	}
	if r.Kind == api.LogKindConnection {
		b, _ := strconv.ParseInt(sum(r, "bytes_sent", "bytes_received"), 10, 64)
		p, _ := strconv.ParseInt(sum(r, "packets_sent", "packets_received"), 10, 64)
		o.put(b, "network", "bytes")
		o.put(p, "network", "packets")
		if ms, ok := whole(r, "began").(int64); ok {
			o.put(clock(ms), "event", "start")
			o.put(clock(r.Time.UnixMilli()), "event", "end")
			o.put((r.Time.UnixMilli()-ms)*1e6, "event", "duration") // in nanoseconds
		}
	}
	related := func(name string, keys ...string) {
		var l []string
		for _, k := range keys {
			if v := r.get(k); v != "" {
				l = append(l, v)
			}
		}
		if len(l) > 0 {
			o.put(l, "related", name)
		}
	}
	related("ip", "source", "destination", "source_nat", "destination_nat")
	related("user", "user")
	related("hosts", "device", "host")
	return o.String()
}

// ocsfVersion is the oldest version of the Open Cybersecurity Schema Framework
// that has everything used here. Later versions only add to it.
const ocsfVersion = "1.1.0"

// ocsf writes JSON as the Open Cybersecurity Schema Framework describes it, for
// Amazon Security Lake and others.
func ocsf(r Record, from origin) string {
	o := object{}
	class := func(uid int, name string, category int, categoryName string, activity int, activityName string) {
		o["class_uid"], o["class_name"] = uid, name
		o["category_uid"], o["category_name"] = category, categoryName
		o["activity_id"], o["activity_name"] = activity, activityName
		o["type_uid"], o["type_name"] = uid*100+activity, name+": "+activityName
	}
	o.put(r.Time.UnixMilli(), "time")
	o.put(r.message(), "message")
	sev := map[int]struct {
		id   int
		name string
	}{critical: {5, "Critical"}, major: {4, "High"}, warning: {3, "Medium"}, notice: {2, "Low"}, info: {1, "Informational"}}[r.Severity]
	o["severity_id"], o["severity"] = sev.id, sev.name
	o.put(ocsfVersion, "metadata", "version")
	o.put(product, "metadata", "product", "name")
	o.put(maker, "metadata", "product", "vendor_name")
	o.put(from.version, "metadata", "product", "version")
	o.put(string(r.Kind), "metadata", "log_name")
	o.put(r.id(), "metadata", "event_code")

	var p pairs // keeps track of what has a place
	source, target, conn := object{}, object{}, object{}
	for prefix, e := range map[string]object{"source": source, "destination": target} {
		e.put(r.get(prefix), "ip")
		e.put(whole(r, prefix+"_port"), "port")
		p.skip(prefix, prefix+"_port")
	}
	source.put(r.get("in"), "interface_name")
	source.put(r.get("device"), "hostname")
	target.put(r.get("out"), "interface_name")
	target.put(r.get("host"), "hostname")
	p.skip("in", "out", "device", "host", "text", "action", "began", "seconds", "severity")
	if t := r.get("protocol"); t != "" {
		conn.put(t, "protocol_name")
		if n, ok := map[string]int{"icmp": 1, "tcp": 6, "udp": 17, "gre": 47, "esp": 50, "icmpv6": 58, "sctp": 132}[t]; ok {
			conn["protocol_num"] = n
		}
		conn["direction_id"], conn["direction"] = 0, "Unknown"
		p.skip("protocol")
	}
	if a := r.get("source"); len(conn) > 0 && a != "" {
		conn["protocol_ver_id"], conn["protocol_ver"] = 4, "Internet Protocol version 4 (IPv4)"
		if isIPv6(a) {
			conn["protocol_ver_id"], conn["protocol_ver"] = 6, "Internet Protocol version 6 (IPv6)"
		}
	}
	profiles := []string{"host"}
	o["device"] = object{"hostname": from.host, "name": from.host, "type_id": 9, "type": "Firewall"}
	control := func() {
		profiles = append(profiles, "security_control")
		set := func(action int, name string, disposition int, disposed string) {
			o["action_id"], o["action"], o["disposition_id"], o["disposition"] = action, name, disposition, disposed
		}
		switch r.get("action") {
		case "allow":
			set(1, "Allowed", 1, "Allowed")
		case "deny", "block":
			set(2, "Denied", 2, "Blocked")
		case "reject":
			set(2, "Denied", 25, "Rejected")
		case "alert":
			// Version 1.1 has no action for traffic that was only watched.
			set(1, "Allowed", 19, "Alert")
		case "continue":
			set(1, "Allowed", 17, "Logged")
		default:
			set(1, "Allowed", 1, "Allowed")
		}
		o.put(r.get("policy"), "firewall_rule", "name")
		p.skip("policy")
	}
	switch r.Kind {
	case api.LogKindPolicy, api.LogKindConnection:
		switch {
		case r.Kind == api.LogKindConnection:
			class(4001, "Network Activity", 4, "Network Activity", 2, "Close")
			t := object{}
			for k, v := range map[string]string{"bytes_out": "bytes_sent", "bytes_in": "bytes_received", "packets_out": "packets_sent", "packets_in": "packets_received"} {
				t.put(whole(r, v), k)
				p.skip(v)
			}
			for _, k := range []string{"bytes", "packets"} {
				n, _ := strconv.ParseInt(sum(r, k+"_sent", k+"_received"), 10, 64)
				t[k] = n
			}
			o.put(t, "traffic")
			if ms, ok := whole(r, "began").(int64); ok {
				o["start_time"], o["end_time"], o["duration"] = ms, r.Time.UnixMilli(), r.Time.UnixMilli()-ms
			} else if s, ok := seconds(r); ok {
				o["duration"] = int64(math.Round(s * 1000))
			}
		case r.stopped():
			class(4001, "Network Activity", 4, "Network Activity", 5, "Refuse")
		case r.get("action") == "continue":
			class(4001, "Network Activity", 4, "Network Activity", 6, "Traffic")
		default:
			class(4001, "Network Activity", 4, "Network Activity", 1, "Open")
		}
		control()
		app := r.get("app")
		if app == "" {
			app = r.get("application")
		} else {
			p.skip("app")
		}
		o.put(app, "app_name")
		if app == r.get("application") {
			p.skip("application")
		}
		o.put(source, "src_endpoint")
		o.put(target, "dst_endpoint")
		o.put(conn, "connection_info")
	case api.LogKindIps, api.LogKindWeb, api.LogKindThreat, api.LogKindMalware:
		class(2004, "Detection Finding", 2, "Findings", 1, "Create")
		control()
		o["status_id"], o["status"] = 1, "New"
		// Entries of the same finding in one connection get different numbers.
		o.put(r.id()+"-"+strconv.FormatInt(r.Time.UnixNano(), 10), "finding_info", "uid")
		o.put(r.title(), "finding_info", "title")
		if c := r.get("category"); c != "" {
			o.put([]string{c}, "finding_info", "types")
		}
		o.put(object{"type_id": 1, "type": "Rule", "name": r.title(), "uid": r.id()}, "finding_info", "analytic")
		p.skip("category", "signature_id")
		if r.Kind != api.LogKindMalware { // whose title does not have the name
			p.skip("signature")
		}
		e := object{}
		e.put(source, "src_endpoint")
		e.put(target, "dst_endpoint")
		e.put(conn, "connection_info")
		if len(e) > 0 {
			o["evidences"] = []object{e}
		}
	case api.LogKindAudit:
		if from := r.get("source"); from == "" {
			source.put("console", "name") // as the audit record means it
		}
		who := object{"name": r.get("user")}
		switch {
		case r.signIn() || r.get("action") == "Sign out":
			if r.signIn() {
				class(3002, "Authentication", 3, "Identity & Access Management", 1, "Logon")
			} else {
				class(3002, "Authentication", 3, "Identity & Access Management", 2, "Logoff")
			}
			o["user"] = who
			o.put(from.host, "dst_endpoint", "hostname")
		default:
			class(6003, "API Activity", 6, "Application Activity", 99, "Other")
			o.put(who, "actor", "user")
			o.put(r.get("action"), "api", "operation")
			o.put("ngfw", "api", "service", "name")
			// This class has no device in version 1.1.
			o.put(from.host, "dst_endpoint", "hostname")
			delete(o, "device")
			profiles = nil
		}
		o.put(source, "src_endpoint")
		o["status_id"], o["status"] = 1, "Success"
		if r.get("ok") != "true" {
			o["status_id"], o["status"] = 2, "Failure"
		}
		o.put(r.get("detail"), "status_detail")
		p.skip("ok", "user", "detail")
	default:
		class(0, "Base Event", 0, "Uncategorized", 99, "Other")
		o.put(from.host, "unmapped", "hostname") // it has no device either
		delete(o, "device")
		profiles = nil
	}
	if len(profiles) > 0 {
		o.put(profiles, "metadata", "profiles")
	}
	p.rest(r, func(k, v string) { o.put(v, "unmapped", k) })
	return o.String()
}
