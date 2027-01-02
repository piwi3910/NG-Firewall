package render

import (
	"encoding/json"
	"fmt"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ptp"
)

// PTPFile tells kvguard-ptp what to do on which interface.
const PTPFile = GeneratedDir + "/ptp.json"

// PTPUnit runs on both members of a cluster. Each keeps its own clock right, and devices
// choose one of two servers themselves, as they do with any two.
const PTPUnit = "kvguard-ptp.service"

func ptpPorts(c model.Config) []ptp.Port {
	var out []ptp.Port
	add := func(p ptp.Port, domain *int, transport *api.PtpTransport, delay *api.PtpDelay) {
		p.Domain, p.Transport = model.Int(domain), string(model.Word(transport))
		if p.Transport == "" {
			p.Transport = string(api.PtpTransportIpv4)
		}
		p.Neighbors = model.Word(delay) == api.PtpDelayPeerToPeer
		out = append(out, p)
	}
	for _, t := range TimeClocks(c) {
		if s := t.Source; s.Type == api.TimeSourceTypePtp {
			add(ptp.Port{Interface: model.Str(s.Interface), Name: s.Name, Socket: t.Socket}, s.Domain, s.Transport, s.Delay)
		}
	}
	for _, s := range model.PtpServers(c) {
		p := ptp.Port{Interface: s.Interface, PerSecond: max(model.Int(s.PerSecond), 1), Priority: 128}
		if s.Priority != nil {
			p.Priority = *s.Priority
		}
		add(p, s.Domain, s.Transport, s.Delay)
	}
	return out
}

func preciseTime(r *Rendered, c model.Config, _ objects.Contents) {
	ports := ptpPorts(c)
	if len(ports) == 0 {
		return
	}
	b, _ := json.MarshalIndent(ports, "", "  ")
	r.Files[PTPFile] = File{Content: string(b) + "\n", Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: PTPUnit, Files: []string{PTPFile}})
}

// ptpInput lets PTP messages in. Without IP they do not pass the rules.
func ptpInput(c model.Config) []string {
	var ports []string
	for _, p := range ptpPorts(c) {
		if p.Transport != string(api.PtpTransportEthernet) {
			ports = append(ports, p.Interface)
		}
	}
	var out []string
	for _, m := range from(model.VrfOf(c), ports) {
		out = append(out, fmt.Sprintf("%sudp dport { 319, 320 } accept", m))
	}
	return out
}
