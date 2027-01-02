package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Local ports of the proxy for connections whose files are scanned: those that
// it opens, and those that were never encrypted. The index is whether malware
// is stopped.
var (
	ScanPortsOpen  = map[api.AntivirusMode]int{api.AntivirusModeDetect: 28015, api.AntivirusModeBlock: 28016}
	ScanPortsPlain = map[api.AntivirusMode]int{api.AntivirusModeDetect: 28017, api.AntivirusModeBlock: 28018}
)

// DefaultScanSize is the size in MB of the largest file to scan.
const DefaultScanSize = 100

// PolicyScan says whether and how downloads of p are scanned for malware.
func PolicyScan(c Config, p api.Policy) api.AntivirusMode {
	if c.Antivirus == nil || !Bool(c.Antivirus.Enabled) || p.Antivirus == nil || Bool(p.Disabled) || p.Action != api.PolicyActionAllow || p.To == Firewall {
		return ""
	}
	return *p.Antivirus
}

// Scans reports whether any policy needs the malware scanner.
func Scans(c Config) bool {
	return slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return PolicyScan(c, p) != "" })
}

// WebPorts lists the ports or port ranges with web connections that are not
// encrypted.
func WebPorts(c Config) []string {
	if c.Antivirus != nil {
		if l := List(c.Antivirus.Ports); len(l) > 0 {
			return l
		}
	}
	return []string{"80", "8080"}
}

func (v *checker) antivirus() {
	inVrf := v.zonesInVrf()
	for _, p := range v.c.Policies {
		if p.Antivirus == nil || *p.Antivirus == "" {
			continue
		}
		where := at("policies", p.Name, "antivirus")
		switch {
		case !p.Antivirus.Valid():
			v.add(where, "Choose detect or block")
		case p.Action != api.PolicyActionAllow:
			v.add(where, "Only traffic that is allowed can be scanned")
		case p.To == Firewall:
			v.add(where, "Traffic to the firewall itself cannot be scanned")
		case inVrf[p.From] || inVrf[p.To]:
			v.add(where, "Traffic of zones with interfaces in a VRF cannot be scanned yet")
		}
	}
	a := v.c.Antivirus
	if a == nil {
		return
	}
	if a.OnFailure != nil && *a.OnFailure != "" && !a.OnFailure.Valid() {
		v.add(at("antivirus", "onFailure"), "Choose allow or deny")
	}
	if a.MaxSize != nil && (*a.MaxSize < 1 || *a.MaxSize > 1000) {
		v.add(at("antivirus", "maxSize"), "Choose a size from 1 to 1000 MB")
	}
	for _, h := range List(a.ExceptHosts) {
		if !HostName(h) {
			v.add(at("antivirus", "exceptHosts"), "%q is not a host name. Enter one such as example.com, which includes every name below it", h)
		}
	}
	ports := v.portRanges(List(a.Ports), at("antivirus", "ports"))
	if !Bool(a.Enabled) {
		return
	}
	if len(ports) == 0 {
		ports = v.portRanges(WebPorts(v.c), at("antivirus", "ports"))
	}
	for _, e := range DecryptPorts(v.c) {
		from, to, err := PortRange(e)
		if err == nil && slices.ContainsFunc(ports, func(o [2]int) bool { return from <= o[1] && o[0] <= to }) {
			v.add(at("antivirus", "ports"), "Port %s is for encrypted connections, see decryption. List here only the others", e)
		}
	}
}
