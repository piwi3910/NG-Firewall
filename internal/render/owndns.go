package render

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

const (
	OwnDNSFile = GeneratedDir + "/own-dns.conf"
	OwnDNSUnit = "kvguard-own-dns.service"
)

// ownDNS serves the programs of the firewall when they use other servers than
// the network. /etc/resolv.conf names its address first. While it does not run,
// they go on to the DNS server for the network at once.
func ownDNS(r *Rendered, c model.Config, _ objects.Contents) {
	servers := model.List(c.System.DnsServers)
	if len(servers) == 0 {
		return
	}
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	b.WriteString(header)
	p("listen-address=%s\nbind-interfaces\nno-hosts\nno-resolv\nstop-dns-rebind\nrebind-localhost-ok\ncache-size=1000", model.OwnDNS)
	for _, s := range servers {
		p("server=%s", s)
	}
	// What only the DNS server for the network knows. // stands for names without dots.
	local := []string{"/"}
	if d := model.Str(c.Dns.Domain); d != "" {
		local = append(local, d)
	}
	for _, d := range model.List(c.Dns.Domains) {
		local = append(local, d.Name)
	}
	for _, h := range model.List(c.Dns.Hosts) {
		if strings.Contains(h.Name, ".") {
			local = append(local, h.Name)
		}
	}
	for _, d := range local {
		d = strings.Trim(d, "/.")
		p("server=/%s/127.0.0.1", d)
		p("rebind-domain-ok=/%s/", strings.TrimPrefix(d, "*."))
	}
	for _, n := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		p("rev-server=%s,127.0.0.1", n)
	}
	r.Files[OwnDNSFile] = File{Content: b.String(), Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: OwnDNSUnit, Files: []string{OwnDNSFile}, Check: []string{"dnsmasq", "--test", "-C"},
		Answers: netip.AddrPortFrom(netip.MustParseAddr(model.OwnDNS), 53)})
}
