package render

import (
	"fmt"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func vrfNames(c model.Config) []string {
	var out []string
	for _, v := range model.List(c.Vrfs) {
		out = append(out, v.Name)
	}
	return out
}

// vrfs adds the device that stands for each VRF.
func vrfs(r *Rendered, c model.Config, _ objects.Contents) {
	for _, v := range vrfNames(c) {
		base := NetworkDir + "/" + FilePrefix + v
		r.Files[base+".netdev"] = File{Content: fmt.Sprintf("%s[NetDev]\nName=%s\nKind=vrf\n\n[VRF]\nTable=%d\n", header, v, model.VrfTable(v)), Mode: 0o644}
		r.Files[base+".network"] = File{Content: fmt.Sprintf("%s[Match]\nName=%s\n\n[Link]\nActivationPolicy=up\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nLLDP=no\nConfigureWithoutCarrier=yes\n", header, v), Mode: 0o644}
	}
}

// from writes the matches for packets that come in through interfaces. In the
// input and forward chains the kernel shows the VRF as the incoming interface
// and keeps the real one apart.
func from(vrfOf map[string]string, interfaces []string) []string {
	var main, vrf []string
	for _, i := range interfaces {
		if vrfOf[i] == "" {
			main = append(main, i)
		} else {
			vrf = append(vrf, i)
		}
	}
	var out []string
	if len(main) > 0 {
		out = append(out, "iifname "+quoted(main)+" ")
	}
	if len(vrf) > 0 {
		out = append(out, "meta sdifname "+quoted(vrf)+" ")
	}
	return out
}

// vrfConnections tracks the connections of each VRF apart, because VRFs may
// use the same addresses.
func (n *nft) vrfConnections() {
	vs := model.List(n.c.Vrfs)
	if len(vs) == 0 {
		return
	}
	for _, d := range []struct{ hook, dev string }{{"prerouting", "iifname"}, {"output", "oifname"}} {
		n.line("  chain vrf_%s {", d.hook)
		n.line("    type filter hook %s priority raw; policy accept;", d.hook)
		for _, v := range vs {
			n.line("    %s %s ct zone set %d", d.dev, quoted(append([]string{v.Name}, v.Interfaces...)), model.VrfTable(v.Name))
		}
		n.line("  }")
	}
}
