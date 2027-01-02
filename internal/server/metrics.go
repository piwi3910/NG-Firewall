package server

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
	"github.com/azrtydxb/Kuvryn-Guard/internal/telemetry"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

// UseTelemetry sends the audit record to t, and shows what t does.
func (s *Server) UseTelemetry(t *telemetry.Manager) {
	s.telemetry = t
	s.audit.OnAdd = func(e api.AuditEntry) {
		t.Audit(e)
		if s.Traffic != nil && s.Traffic.Services != nil {
			s.Traffic.Services.Add(traffic.Did(e))
		}
	}
}

func (s *Server) GetMetrics(ctx context.Context, _ api.GetMetricsRequestObject) (api.GetMetricsResponseObject, error) {
	return api.GetMetrics200TextResponse(telemetry.Text(s.Metrics(ctx))), nil
}

func (s *Server) GetTelemetryStatus(context.Context, api.GetTelemetryStatusRequestObject) (api.GetTelemetryStatusResponseObject, error) {
	return api.GetTelemetryStatus200JSONResponse(s.telemetry.Status()), nil
}

// measures collects metrics in order.
type measures struct {
	list []telemetry.Metric
	at   map[string]int
}

func (m *measures) add(counter bool, name, help string, value float64, labels ...string) {
	i, ok := m.at[name]
	if !ok {
		i = len(m.list)
		m.at[name] = i
		m.list = append(m.list, telemetry.Metric{Name: name, Help: help, Counter: counter})
	}
	var fs []telemetry.Field
	for j := 0; j+1 < len(labels); j += 2 {
		fs = append(fs, telemetry.Field{Key: labels[j], Value: labels[j+1]})
	}
	// Prometheus refuses everything when two samples have the same labels.
	if slices.ContainsFunc(m.list[i].Samples, func(x telemetry.Sample) bool { return slices.Equal(x.Labels, fs) }) {
		return
	}
	m.list[i].Samples = append(m.list[i].Samples, telemetry.Sample{Labels: fs, Value: value})
}

func (m *measures) gauge(name, help string, value float64, labels ...string) {
	m.add(false, name, help, value, labels...)
}

func (m *measures) counter(name, help string, value float64, labels ...string) {
	m.add(true, name, help, value, labels...)
}

func truth(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// Metrics measures the firewall. What cannot be measured now is left out.
func (s *Server) Metrics(ctx context.Context) []telemetry.Metric {
	m := &measures{at: map[string]int{}}
	c, v := s.engine.Running()
	c = model.Effective(c)
	m.gauge("ngfw_info", "Software of the firewall, always 1", 1, "version", s.version, "architecture", runtime.GOARCH)
	m.gauge("ngfw_config_version", "Number of the running configuration", float64(v.Version))
	m.gauge("ngfw_config_fault", "1 when the running configuration is not fully applied", truth(s.engine.Fault() != ""))
	machine(m)
	hardwareMetrics(m, s.Hardware.Last())
	ports(m, c, "/sys/class/net")
	if st, err := s.GetPolicyStatus(ctx, api.GetPolicyStatusRequestObject{}); err == nil {
		if l, ok := st.(api.GetPolicyStatus200JSONResponse); ok {
			for _, p := range l {
				m.counter("ngfw_policy_connections_total", "New connections that matched a policy, since the last commit", float64(p.Matches), "policy", p.Name)
			}
		}
	}
	check := review.Look(s.engine.View(), review.Facts{SecurityUpdate: s.securityUpdate()})
	m.gauge("ngfw_security_score", "Result of the security check, from 0 to 100", float64(check.Score))
	open := map[api.Importance]int{}
	for _, f := range check.Findings {
		if f.Kind == api.SecurityFindingKindSecurity && !model.Bool(f.Accepted) {
			open[f.Importance]++
		}
	}
	for _, i := range []api.Importance{api.ImportanceHigh, api.ImportanceMedium, api.ImportanceLow} {
		m.gauge("ngfw_security_findings", "Open findings of the security check", float64(open[i]), "importance", string(i))
	}
	for _, o := range s.engine.Objects().Status("") {
		m.gauge("ngfw_object_ranges", "Address ranges in an object", float64(o.Count), "object", o.Name)
		m.gauge("ngfw_object_failed", "1 when the last update of an object failed", truth(o.Error != nil), "object", o.Name)
	}
	if s.Monitors != nil {
		for _, x := range s.Monitors.Status() {
			if !x.Tested {
				continue
			}
			m.gauge("ngfw_monitor_up", "1 when a monitor reaches its target", truth(x.Up), "monitor", x.Name)
			if x.Milliseconds != nil {
				m.gauge("ngfw_monitor_duration_seconds", "Duration of the last successful test", *x.Milliseconds/1000, "monitor", x.Name)
			}
		}
	}
	if s.certs != nil {
		for _, x := range s.certs.Status(c) {
			if x.Expires != nil {
				m.gauge("ngfw_certificate_expiry_timestamp_seconds", "When the certificate in use expires", float64(x.Expires.Unix()), "certificate", x.Name)
			}
		}
	}
	if st, err := s.GetPublishedStatus(ctx, api.GetPublishedStatusRequestObject{}); err == nil {
		if l, ok := st.(api.GetPublishedStatus200JSONResponse); ok {
			for _, x := range l {
				m.gauge("ngfw_published_service_up", "1 when a published service has a working server", truth(x.Up), "service", x.Name)
				m.gauge("ngfw_published_service_connections", "Connections to a published service now", float64(x.Connections), "service", x.Name)
				m.counter("ngfw_published_service_connections_total", "Connections to a published service", float64(x.TotalConnections), "service", x.Name)
				m.counter("ngfw_published_service_received_bytes_total", "Received from visitors", float64(x.BytesIn), "service", x.Name)
				m.counter("ngfw_published_service_sent_bytes_total", "Sent to visitors", float64(x.BytesOut), "service", x.Name)
				m.counter("ngfw_published_service_errors_total", "Connections to servers that failed", float64(deref(x.Errors)), "service", x.Name)
				m.gauge("ngfw_published_service_queue", "Visitors that wait for a free server", float64(deref(x.Queued)), "service", x.Name)
				for _, v := range x.Servers {
					up := v.State == api.PublishedServerStatusStateUp || v.State == api.PublishedServerStatusStateUnchecked
					m.gauge("ngfw_published_server_up", "1 when a server gets traffic", truth(up), "service", x.Name, "server", v.Name)
				}
			}
		}
	}
	if s.WebFirewall != nil {
		for _, x := range s.WebFirewall.Status(ctx).Services {
			m.counter("ngfw_web_firewall_inspected_requests_total", "Requests inspected by the web application firewall", float64(x.Inspected), "service", x.Name)
			m.counter("ngfw_web_firewall_suspicious_requests_total", "Requests that looked like an attack", float64(x.Suspicious), "service", x.Name)
			m.counter("ngfw_web_firewall_blocked_requests_total", "Requests that were stopped", float64(x.Blocked), "service", x.Name)
		}
	}
	if s.Ips != nil {
		for _, x := range s.Ips.Status(ctx).Engines {
			m.gauge("ngfw_ips_running", "1 when an engine of intrusion prevention works", truth(x.Running), "mode", string(x.Mode))
		}
	}
	s.extras(ctx, m, c)
	if s.telemetry != nil {
		for _, x := range s.telemetry.Status() {
			l := []string{"destination", x.Name, "type", string(x.Type)}
			m.counter("ngfw_telemetry_sent_total", "Entries sent to a destination", float64(x.Sent), l...)
			m.counter("ngfw_telemetry_lost_total", "Entries that a destination did not get", float64(x.Lost), l...)
		}
	}
	return m.list
}

// extras measures the features that are only there when they are configured.
func (s *Server) extras(ctx context.Context, m *measures, c model.Config) {
	if len(model.GuestInterfaces(c)) > 0 && s.Guests != nil {
		m.gauge("ngfw_guest_devices", "Guest devices that are signed in", float64(len(s.Guests.Status().Devices)))
	}
	if _, on := model.Quarantine(c); on && s.Quarantine != nil {
		m.gauge("ngfw_quarantine_devices", "Devices in quarantine", float64(len(s.Quarantine.Status().Devices)))
	}
	if len(model.Decoys(c)) > 0 && s.Honeypot != nil {
		m.gauge("ngfw_honeypot_senders", "Senders that connected to the honeypot in the last 30 days", float64(len(s.Honeypot.Status().Senders)))
	}
	if _, on := model.Behaviour(c); on && s.Reports != nil && s.Reports.Behaviour != nil {
		m.gauge("ngfw_unusual_behaviour", "Unusual behaviour of devices that nobody called normal", float64(len(s.Reports.Behaviour.Status().Findings)))
	}
	if _, on := model.BlockAttackers(c); on && s.Quarantine != nil {
		m.gauge("ngfw_blocked_senders", "Senders on the internet that are blocked for a while", float64(len(s.Quarantine.Blocked().Senders)))
	}
	if s.VPN != nil {
		// Several devices can share the name of a peer, so they count together.
		type name struct{ iface, peer string }
		type sum struct{ connected, rx, tx float64 }
		sums, order := map[name]*sum{}, []name(nil)
		for _, t := range s.VPN.Status(ctx, c) {
			m.gauge("ngfw_vpn_failed", "1 when a VPN interface does not work", truth(t.Error != nil), "interface", t.Interface, "type", t.Type)
			for _, p := range t.Peers {
				k := name{t.Interface, p.Name}
				if sums[k] == nil {
					sums[k], order = &sum{}, append(order, k)
				}
				x := sums[k]
				x.connected, x.rx, x.tx = x.connected+truth(p.Connected), x.rx+float64(p.RxBytes), x.tx+float64(p.TxBytes)
			}
		}
		for _, k := range order {
			l := []string{"interface", k.iface, "peer", k.peer}
			m.gauge("ngfw_vpn_peer_connected", "Connected devices of a VPN peer", sums[k].connected, l...)
			m.counter("ngfw_vpn_peer_received_bytes_total", "Received from a VPN peer", sums[k].rx, l...)
			m.counter("ngfw_vpn_peer_sent_bytes_total", "Sent to a VPN peer", sums[k].tx, l...)
		}
	}
	if st, err := s.GetRoutingNeighbors(ctx, api.GetRoutingNeighborsRequestObject{}); err == nil {
		if l, ok := st.(api.GetRoutingNeighbors200JSONResponse); ok {
			for _, x := range l {
				m.gauge("ngfw_routing_neighbor_up", "1 when a neighbor of a routing protocol works", truth(x.Up),
					"protocol", string(x.Protocol), "vrf", model.Str(x.Vrf), "interface", model.Str(x.Interface), "neighbor", x.Neighbor)
			}
		}
	}
	if s.Platform != nil {
		for _, x := range s.Platform.Modules() {
			if x.State == api.ModuleStateOff {
				continue
			}
			m.gauge("ngfw_module_running", "1 when a module works", truth(x.State == api.ModuleStateRunning), "module", x.Name)
			if x.MemoryBytes != nil {
				m.gauge("ngfw_module_memory_bytes", "Memory of a module", float64(*x.MemoryBytes), "module", x.Name)
			}
		}
	}
	if s.Bastion != nil && c.Bastion != nil && model.Bool(c.Bastion.Enabled) {
		x := s.Bastion.Status()
		m.gauge("ngfw_bastion_running", "1 when the SSH bastion answers", truth(x.Running))
		m.gauge("ngfw_bastion_sessions", "Open sessions of the SSH bastion", float64(len(x.Sessions)))
	}
	if s.Central != nil {
		x := s.Central.Status()
		if x.Server != nil {
			m.gauge("ngfw_central_connected", "1 when the central server answers", truth(x.Server.Connected))
		}
		for _, f := range x.Firewalls {
			m.gauge("ngfw_managed_firewall_connected", "1 when a managed firewall is connected", truth(f.Connected), "firewall", f.Name)
			m.gauge("ngfw_managed_firewall_in_sync", "1 when a managed firewall has its shared configurations in force", truth(f.InSync), "firewall", f.Name)
		}
	}
	if s.Cluster != nil && model.Clustered(c) {
		for _, x := range s.Cluster.Status().Members {
			m.gauge("ngfw_cluster_member_online", "1 when a member of the cluster answers", truth(x.Online), "member", x.Name)
			m.gauge("ngfw_cluster_member_in_sync", "1 when a member has the configuration of the cluster", truth(x.InSync), "member", x.Name)
			m.gauge("ngfw_cluster_member_active", "1 when a member handles traffic", truth(len(x.Active) > 0), "member", x.Name)
		}
	}
	if s.Sdwan != nil {
		x := s.Sdwan.Status()
		for _, l := range x.Lines {
			sdwanQuality(m, "ngfw_sdwan_line", "an SD-WAN line", l.Measure, "line", l.Name)
		}
		for _, t := range x.Tunnels {
			sdwanQuality(m, "ngfw_sdwan_tunnel", "a connection to another site", t.Measure, "site", t.Site, "line", t.Line, "remote_line", strconv.Itoa(t.RemoteLine))
		}
	}
	if s.Mobile != nil {
		for _, x := range s.Mobile.Status() {
			m.gauge("ngfw_mobile_connected", "1 when a mobile interface has a connection", truth(x.Connected), "interface", x.Name)
			m.gauge("ngfw_mobile_active", "1 when a mobile interface carries the internet traffic", truth(x.Active), "interface", x.Name)
			if x.SignalPercent != nil {
				m.gauge("ngfw_mobile_signal_ratio", "Strength of the mobile signal, from 0 to 1", float64(*x.SignalPercent)/100, "interface", x.Name)
			}
		}
	}
	if s.Ups != nil && model.HasUps(c) {
		x := s.Ups.Status()
		m.gauge("ngfw_ups_answers", "1 when the UPS answers", truth(x.Answers))
		if x.OnBattery != nil {
			m.gauge("ngfw_ups_on_battery", "1 while the power is out", truth(*x.OnBattery))
		}
		if x.BatteryPercent != nil {
			m.gauge("ngfw_ups_battery_ratio", "Charge of the battery, from 0 to 1", float64(*x.BatteryPercent)/100)
		}
		if x.RuntimeSeconds != nil {
			m.gauge("ngfw_ups_runtime_seconds", "How long the battery lasts", float64(*x.RuntimeSeconds))
		}
		if x.LoadPercent != nil {
			m.gauge("ngfw_ups_load_ratio", "Load of the UPS, from 0 to 1", float64(*x.LoadPercent)/100)
		}
	}
	if s.Clock != nil {
		x := s.Clock.Status(ctx)
		m.gauge("ngfw_time_synchronized", "1 while the clock follows a time source", truth(x.Synchronized))
		if x.OffsetSeconds != nil {
			m.gauge("ngfw_time_offset_seconds", "How far the clock is ahead of the right time", *x.OffsetSeconds)
			m.gauge("ngfw_time_accuracy_seconds", "The most that the clock can be wrong", *x.AccuracySeconds)
		}
		for _, r := range x.Receivers {
			m.gauge("ngfw_time_receiver_working", "1 while a receiver or clock device gives the time", truth(r.Working), "name", r.Name)
		}
	}
	if s.DnsFilter != nil && model.DnsFiltering(c) {
		x := s.DnsFilter.Status()
		m.gauge("ngfw_dns_filter_working", "1 when questions go through the DNS filter", truth(x.Filtering))
		m.gauge("ngfw_dns_filter_failed", "1 when something is wrong with the DNS filter", truth(x.Error != nil))
	}
	if s.Decryption != nil && model.Scans(c) {
		x := s.antivirus(ctx)
		m.gauge("ngfw_antivirus_ready", "1 when the malware scanner works", truth(x.Ready))
		m.counter("ngfw_antivirus_scanned_total", "Files scanned for malware", float64(x.Scanned))
		m.counter("ngfw_antivirus_found_total", "Files with malware", float64(x.Found))
		m.counter("ngfw_antivirus_stopped_total", "Files with malware that did not get through", float64(x.Stopped))
		m.counter("ngfw_antivirus_failed_total", "Files without a verdict", float64(x.Failed))
	}
	if _, on := model.AiGateway(c); on && s.AiGateway != nil {
		x := s.AiGateway.Status()
		m.gauge("ngfw_ai_gateway_working", "1 when programs get answers through the AI gateway", truth(x.Working))
		m.gauge("ngfw_ai_gateway_failed", "1 when something is wrong with the AI gateway", truth(x.Error != nil))
	}
	if s.Decryption != nil && model.Decrypts(c) {
		x := s.Decryption.Status(ctx)
		m.gauge("ngfw_decryption_running", "1 when decryption works", truth(x.Running))
		m.gauge("ngfw_decryption_connections", "Connections that go through decryption now", float64(x.Connections))
		m.counter("ngfw_decryption_decrypted_total", "Connections that were decrypted", float64(x.Decrypted))
		m.counter("ngfw_decryption_checked_total", "Connections whose certificate was in order", float64(x.Checked))
		m.counter("ngfw_decryption_passed_total", "Connections that passed without decryption", float64(x.Passed))
		m.counter("ngfw_decryption_stopped_total", "Connections that decryption stopped", float64(x.Stopped))
	}
	if _, on := model.Threats(c); on && s.Threats != nil {
		for _, x := range s.Threats.Status(c).Lists {
			m.gauge("ngfw_threat_list_entries", "Addresses in a list of threat blocking", float64(x.Entries), "list", x.Name)
			m.gauge("ngfw_threat_list_failed", "1 when the last update of a list failed", truth(x.Error != nil), "list", x.Name)
			m.counter("ngfw_threat_blocked_packets_total", "Packets stopped by a list", float64(x.PacketsIn), "list", x.Name, "direction", "in")
			m.counter("ngfw_threat_blocked_packets_total", "Packets stopped by a list", float64(x.PacketsOut), "list", x.Name, "direction", "out")
		}
	}
	if s.assistant != nil {
		if x := s.assistant.Status(); x.Enabled {
			m.gauge("ngfw_assistant_tokens_today", "Tokens that the AI assistant used today", float64(x.TokensToday))
			if x.DailyTokens != nil {
				m.gauge("ngfw_assistant_tokens_limit", "Tokens that the AI assistant may use each day", float64(*x.DailyTokens))
			}
		}
	}
	if s.network.ddns != nil {
		for _, x := range s.network.ddns.Status(c) {
			m.gauge("ngfw_dynamic_dns_failed", "1 when the last update of a name failed", truth(x.Error != nil), "name", x.Hostname)
		}
	}
}

// sdwanQuality adds what SD-WAN measures. Nothing is known of a line that is
// not measured.
func sdwanQuality(m *measures, name, what string, q api.SdwanMeasure, labels ...string) {
	if q.State != api.SdwanMeasureStateUp && q.State != api.SdwanMeasureStateDown {
		return
	}
	m.gauge(name+"_up", "1 when "+what+" works", truth(q.State == api.SdwanMeasureStateUp), labels...)
	if q.LatencyMs != nil {
		m.gauge(name+"_latency_seconds", "Time there and back over "+what, *q.LatencyMs/1000, labels...)
	}
	if q.JitterMs != nil {
		m.gauge(name+"_jitter_seconds", "Variation of the time there and back over "+what, *q.JitterMs/1000, labels...)
	}
	if q.LossPercent != nil {
		m.gauge(name+"_loss_ratio", "Lost packets on "+what+", from 0 to 1", *q.LossPercent/100, labels...)
	}
}

// hertz is the unit of times in /proc/stat, on every processor we support.
const hertz = 100

func machine(m *measures) {
	up, _ := strconv.ParseFloat(readWord("/proc/uptime"), 64)
	load, _ := strconv.ParseFloat(readWord("/proc/loadavg"), 64)
	total, used := memory()
	m.gauge("ngfw_uptime_seconds", "Time since the start of the machine", up)
	m.gauge("ngfw_load1", "One minute load average", load)
	m.gauge("ngfw_processors", "Processor cores", float64(runtime.NumCPU()))
	m.gauge("ngfw_memory_bytes", "Memory of the machine", float64(total))
	m.gauge("ngfw_memory_used_bytes", "Memory in use", float64(used))
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		first, _, _ := strings.Cut(string(b), "\n")
		f := strings.Fields(first)
		for i, mode := range []string{"user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"} {
			if i+1 < len(f) {
				n, _ := strconv.ParseFloat(f[i+1], 64)
				m.counter("ngfw_cpu_seconds_total", "Time of all processor cores together", n/hertz, "mode", mode)
			}
		}
	}
	if n := readInt("/proc/sys/net/netfilter/nf_conntrack_max"); n > 0 {
		m.gauge("ngfw_connections", "Tracked connections", float64(readInt("/proc/sys/net/netfilter/nf_conntrack_count")))
		m.gauge("ngfw_connections_max", "Connections that can be tracked", float64(n))
	}
	seen := map[uint64]bool{}
	for _, dir := range []string{"/", "/var/lib/kvguard", "/var/log"} {
		var st syscall.Stat_t
		var fs syscall.Statfs_t
		if syscall.Stat(dir, &st) != nil || seen[uint64(st.Dev)] || syscall.Statfs(dir, &fs) != nil {
			continue
		}
		seen[uint64(st.Dev)] = true
		m.gauge("ngfw_disk_bytes", "Size of a file system", float64(fs.Blocks)*float64(fs.Bsize), "path", dir)
		m.gauge("ngfw_disk_free_bytes", "Free space of a file system", float64(fs.Bavail)*float64(fs.Bsize), "path", dir)
	}
	temperatures(m, "/sys/class/hwmon")
}

func temperatures(m *measures, sys string) {
	files, _ := filepath.Glob(sys + "/*/temp*_input")
	seen := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
		if err != nil {
			continue
		}
		chip := filepath.Dir(f)
		sensor := strings.TrimSuffix(filepath.Base(f), "_input")
		if l, err := os.ReadFile(chip + "/" + sensor + "_label"); err == nil {
			sensor = strings.TrimSpace(string(l))
		}
		name := readWord(chip + "/name")
		if seen[name+"\x00"+sensor] {
			sensor += " " + filepath.Base(chip) // two of the same kind
		}
		seen[name+"\x00"+sensor] = true
		m.gauge("ngfw_temperature_celsius", "Temperature that a sensor reports", n/1000, "chip", name, "sensor", sensor)
	}
}

func ports(m *measures, c model.Config, sys string) {
	zone := map[string]string{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			zone[i] = z.Name
		}
	}
	for _, i := range c.Interfaces {
		dir := filepath.Join(sys, i.Name)
		if _, err := os.Stat(dir); err != nil {
			m.gauge("ngfw_interface_up", "1 when the link is connected", 0, "interface", i.Name, "zone", zone[i.Name])
			continue
		}
		l := []string{"interface", i.Name, "zone", zone[i.Name]}
		// Interfaces without a cable, such as PPPoE, say unknown.
		state := readWord(dir + "/operstate")
		m.gauge("ngfw_interface_up", "1 when the link is connected", truth(state == "up" || state == "unknown"), l...)
		if n := readInt(dir + "/speed"); n > 0 {
			m.gauge("ngfw_interface_speed_bits_per_second", "Speed of the link", float64(n)*1e6, l...)
		}
		for _, x := range []struct{ file, name, help string }{
			{"rx_bytes", "ngfw_interface_received_bytes_total", "Received bytes"},
			{"tx_bytes", "ngfw_interface_sent_bytes_total", "Sent bytes"},
			{"rx_packets", "ngfw_interface_received_packets_total", "Received packets"},
			{"tx_packets", "ngfw_interface_sent_packets_total", "Sent packets"},
			{"rx_errors", "ngfw_interface_received_errors_total", "Received packets with errors"},
			{"tx_errors", "ngfw_interface_sent_errors_total", "Packets that could not be sent"},
			{"rx_dropped", "ngfw_interface_received_dropped_total", "Received packets that were dropped"},
			{"tx_dropped", "ngfw_interface_sent_dropped_total", "Packets dropped instead of sent"},
		} {
			m.counter(x.name, x.help, float64(readInt(dir+"/statistics/"+x.file)), l...)
		}
	}
}
