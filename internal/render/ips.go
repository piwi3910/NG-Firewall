package render

import (
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// The connection mark remembers how a connection is inspected. Only the bits
// of markMask are ours. Everybody else has to leave them alone.
const (
	markMask = 0x00070000
	markMode = 0x00030000
	// markDone is also what the engine puts on the packet when it has seen
	// enough of a connection.
	markDone = 0x00040000
)

var marks = map[api.IpsMode]uint32{api.IpsModeDetect: 0x00010000, api.IpsModeBlock: 0x00020000}

// firstQueue is where the kernel queues of each engine start.
var firstQueue = map[api.IpsMode]int{api.IpsModeBlock: 100, api.IpsModeDetect: 200}

// Queues is how many packets each engine can look at together.
var Queues = min(runtime.NumCPU(), 32)

// LogGroup is the kernel log group that kvguardd listens to.
const LogGroup = 7

// Where the engines find their signatures and talk to kvguardd.
const (
	IpsRulesDir = "/var/cache/kvguard/ips"
	IpsRunDir   = "/run/kvguard/ips"
)

// IpsCacheDir is where the engine for m keeps its signatures ready to use.
// Preparing them again at each start takes minutes on a small processor.
func IpsCacheDir(m string) string { return PlatformDir + "/signatures/" + m }

// NotePrefix starts the report of a policy that leaves the decision to others.
const NotePrefix = "N"

// WebsitePrefix starts the report of a policy whose web filter blocked a
// website.
const WebsitePrefix = "W"

// logTo sends the packet to kvguardd. show says whether to list it; without that
// it only tells which policy the connection belongs to, for later alerts.
func logTo(show bool, policy string, action api.EventAction) string {
	kind := "I"
	if show {
		kind = "L"
	}
	if policy == "" {
		policy = "-"
	}
	return fmt.Sprintf(`log prefix "%s %s %s" group %d snaplen 128`, kind, policy, action, LogGroup)
}

var notInspected = fmt.Sprintf("ct mark and 0x%08x == 0 ", markMode)

func inspectedBy(m api.IpsMode) string {
	return fmt.Sprintf("ct mark and 0x%08x == 0x%08x ", markMode, marks[m])
}

func queueRange(m api.IpsMode) string {
	from := firstQueue[m]
	if Queues == 1 {
		return fmt.Sprint(from)
	}
	return fmt.Sprintf("%d:%d", from, from+Queues-1)
}

// toQueue picks the queue for a packet. Both directions of a connection come
// to the same one. A plain range of queues would only look at the addresses, so
// all connections between two hosts would share one processor.
func toQueue(m api.IpsMode) string {
	if Queues == 1 {
		return fmt.Sprintf("to %d", firstQueue[m])
	}
	return fmt.Sprintf("to symhash mod %d offset %d", Queues, firstQueue[m])
}

// inspect writes the chains that hand packets to the engines.
func (n *nft) inspect(modes []api.IpsMode) {
	if len(modes) == 0 {
		return
	}
	for _, m := range modes {
		bypass := "flags bypass "
		if m == api.IpsModeBlock && *model.IpsSettings(n.c).OnFailure == api.IpsOnFailureDeny {
			bypass = ""
		}
		n.line("  chain inspect_%s {", m)
		n.line("    queue %s%s", bypass, toQueue(m))
		n.line("  }")
	}
	n.line("  chain inspected {")
	n.line("    type filter hook postrouting priority mangle; policy accept;")
	n.line("    meta mark and 0x%08x != 0 ct mark and 0x%08x != 0 ct mark set ct mark and 0x%08x or 0x%08x", markDone, markMode, ^uint32(markMask), markDone)
	n.line("  }")
}

// IpsConfigFile is the configuration of the engine for m.
func IpsConfigFile(m api.IpsMode) string { return GeneratedDir + "/ips-" + string(m) + ".yaml" }

// homeNetworks lists what the signatures call the home network.
func homeNetworks(c model.Config, contents objects.Contents) string {
	var out []string
	add := func(p netip.Prefix) {
		if s := p.Masked().String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if l := model.List(model.IpsSettings(c).HomeNetworks); len(l) > 0 {
		for _, o := range l {
			for _, r := range contents[o] {
				for _, p := range r.Prefixes() {
					add(p)
				}
			}
		}
	}
	if len(out) == 0 {
		for _, s := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"} {
			add(netip.MustParsePrefix(s))
		}
		for _, i := range c.Interfaces {
			for _, a := range model.List(i.Addresses) {
				if p, err := netip.ParsePrefix(a); err == nil {
					add(p)
				}
			}
		}
	}
	return strings.Join(out, ",")
}

// ips writes a Suricata configuration for each kind of inspection in use.
func ips(r *Rendered, c model.Config, contents objects.Contents) {
	for _, m := range model.IpsModes(c) {
		allow := m == api.IpsModeDetect || *model.IpsSettings(c).OnFailure == api.IpsOnFailureAllow
		file := suricata(m, homeNetworks(c, contents), allow)
		r.Files[IpsConfigFile(m)] = File{Content: file, Mode: 0o600}
	}
}

func suricata(m api.IpsMode, home string, failOpen bool) string {
	open, exception := "no", "auto"
	if failOpen {
		open, exception = "yes", "ignore"
	}
	protocols := ""
	for _, p := range []string{"telnet", "rfb", "mqtt", "krb5", "bittorrent-dht", "snmp", "ike", "dcerpc", "ftp", "websocket", "rdp", "ssh",
		"doh2", "http2", "nfs", "tftp", "ntp", "quic", "dhcp", "sip", "mdns", "pgsql", "modbus", "dnp3", "enip", "smtp", "pop3"} {
		protocols += "    " + p + ": { enabled: yes }\n"
	}
	return "%YAML 1.1\n---\n" + header + strings.NewReplacer(
		"@HOME@", home, "@MODE@", string(m), "@RUN@", IpsRunDir, "@RULES@", IpsRulesDir, "@CACHE@", IpsCacheDir(string(m)), "@OPEN@", open, "@EXCEPTION@", exception,
		"@MARK@", fmt.Sprint(markDone), "@PROTOCOLS@", protocols).Replace(suricataTemplate)
}

const suricataTemplate = `suricata-version: "8.0"
vars:
  address-groups:
    HOME_NET: "[@HOME@]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
    SIP_PORTS: "[5060, 5061]"
default-log-dir: @RUN@
stats: { enabled: no }
logging:
  default-log-level: notice
  outputs:
    - console: { enabled: yes }
# Alerts go straight to kvguardd, not to a disk.
outputs:
  - eve-log:
      enabled: yes
      filetype: unix_stream
      filename: @RUN@/@MODE@.events
      types:
        - alert: { metadata: yes, tagged-packets: no }
unix-command: { enabled: yes, filename: @RUN@/@MODE@.control }
default-rule-path: @RULES@
rule-files: [@MODE@.rules]
classification-file: @RULES@/classification.config
reference-config-file: /etc/suricata/reference.config
threshold-file: /etc/suricata/threshold.config
runmode: workers
max-pending-packets: 2048
nfq:
  mode: accept
  fail-open: @OPEN@
  batchcount: 20
  # Tells the kernel that a connection needs no more inspection.
  bypass-mark: @MARK@
  bypass-mask: @MARK@
exception-policy: @EXCEPTION@
defrag: { memcap: 32 MiB, hash-size: 65536, trackers: 65535, max-frags: 65535, prealloc: no, timeout: 60 }
flow: { memcap: 128 MiB, hash-size: 65536, prealloc: 1000, emergency-recovery: 30 }
stream:
  memcap: 64 MiB
  prealloc-sessions: 256
  # The kernel already checked them, or the network card will.
  checksum-validation: no
  inline: auto
  bypass: yes
  # After a restart of the engine, connections in progress go on.
  midstream: yes
  reassembly: { memcap: 256 MiB, depth: 1 MiB, toserver-chunk-size: 2560, toclient-chunk-size: 2560, randomize-chunk-size: yes }
host: { hash-size: 4096, prealloc: 100, memcap: 32 MiB }
detect:
  profile: medium
  sgh-mpm-context: auto
  sgh-mpm-caching: yes
  sgh-mpm-caching-path: @CACHE@
  # Counts from when the engine last loaded a file.
  sgh-mpm-caching-max-age: 3d
  prefilter: { default: mpm }
  grouping: {}
mpm-algo: auto
spm-algo: auto
threading: { set-cpu-affinity: no, detect-thread-ratio: 1.0 }
pcre: { match-limit: 3500, match-limit-recursion: 1500 }
asn1-max-frames: 256
host-os-policy: { linux: [0.0.0.0/0] }
app-layer:
  protocols:
    tls:
      enabled: yes
      detection-ports: { dp: 443 }
      ja3-fingerprints: auto
      ja4-fingerprints: auto
      # Nothing can be found in what is encrypted, so it takes the fast path.
      encryption-handling: bypass
    imap: { enabled: detection-only }
    smb: { enabled: yes, detection-ports: { dp: "139, 445" } }
    dns:
      tcp: { enabled: yes, detection-ports: { dp: 53 } }
      udp: { enabled: yes, detection-ports: { dp: 53 } }
    ldap:
      tcp: { enabled: yes, detection-ports: { dp: "389, 3268" } }
      udp: { enabled: yes, detection-ports: { dp: "389, 3268" } }
    http:
      enabled: yes
      libhtp:
        default-config:
          personality: IDS
          request-body-limit: 100 KiB
          response-body-limit: 100 KiB
          request-body-minimal-inspect-size: 32 KiB
          request-body-inspect-window: 4 KiB
          response-body-minimal-inspect-size: 40 KiB
          response-body-inspect-window: 16 KiB
          response-body-decompress-layer-limit: 2
          http-body-inline: auto
          double-decode-path: no
          double-decode-query: no
@PROTOCOLS@`

// IpsArguments start the engine for m.
func IpsArguments(m api.IpsMode) []string {
	return []string{"-c", IpsConfigFile(m), "-q", queueRange(m), "--runmode", "workers"}
}
