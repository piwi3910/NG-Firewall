package render

import (
	"fmt"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// The DNS filter is Nexora in three containers: the engine answers devices,
// and the manager with its database gives it settings and shows the screens.
// Only the engine can be reached from the network, and only through the rules
// below. Everything else listens on this machine alone.
const (
	DnsFilterPort    = 5300
	DnsFilterMetrics = 5301
	DnsFilterWeb     = 5302
	DnsFilterControl = 5303
	// DnsFilterDir has the state of the filter. It can be deleted: everything
	// in it is made from the configuration again.
	DnsFilterDir = "/var/lib/kvguard-dns"
	// DnsStoppedName is a file there with domains that dnsmasq asks nobody
	// about, because a device used them in a suspicious way.
	DnsStoppedName = "stopped.conf"
	// PostgresBin has the programs of the database, in the image of the filter.
	PostgresBin = "/usr/lib/postgresql/17/bin"
	// DnsEngineFile is the configuration of the engine.
	DnsEngineFile = GeneratedDir + "/dns-engine.toml"
	// dnsFilterSet has port 53 while the engine works. Without it, questions
	// go to dnsmasq as if there were no filter.
	dnsFilterSet = "dns_filter"
	// DnsFilterProbe is a name that only dnsmasq on this machine knows. The
	// filter works if it can answer it.
	DnsFilterProbe = "dns-filter.ngfw.internal"
)

// DnsFilterOn and DnsFilterOff send questions to the engine, or not.
var (
	DnsFilterOn  = fmt.Sprintf("add element %s %s { 53 }\n", Table, dnsFilterSet)
	DnsFilterOff = fmt.Sprintf("flush set %s %s\n", Table, dnsFilterSet)
)

func dnsFilter(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.DnsFiltering(c) {
		return
	}
	r.Files[DnsEngineFile] = File{Content: header + fmt.Sprintf(`node_name = "firewall"
state_dir = "%[1]s/engine/state"
join_token_file = "%[1]s/engine/join-token"
management_urls = ["https://127.0.0.1:%[2]d"]
listen_udp = ["0.0.0.0:%[3]d", "[::]:%[3]d"]
listen_tcp = ["0.0.0.0:%[3]d", "[::]:%[3]d"]
metrics_listen = "127.0.0.1:%[4]d"
`, DnsFilterDir, DnsFilterControl, DnsFilterPort, DnsFilterMetrics), Mode: 0o644}
}

func (n *nft) dnsFilterSet() {
	if model.DnsFiltering(n.c) {
		n.line("  set %s { type inet_service; }", dnsFilterSet)
	}
}

// dnsFilterRedirect sends questions to the engine. The engine still sees which
// device asks.
func dnsFilterRedirect(c model.Config) []string {
	ports := AccessPorts(c, api.ZoneAccessDns)
	if !model.DnsFiltering(c) || len(ports) == 0 {
		return nil
	}
	from := "iifname " + quoted(ports) + " "
	const question = "meta l4proto { tcp, udp } th dport "
	// Only the port changes. redirect would also put in the first address of the port,
	// and the answer to a question to another one would then not be known as such.
	out := []string{fmt.Sprintf("%sfib daddr type local %s@%s dnat to :%d", from, question, dnsFilterSet, DnsFilterPort)}
	if model.Bool(c.DnsFilter.Intercept) {
		out = append(out, fmt.Sprintf("%s%s@%s redirect to :%d", from, question, dnsFilterSet, DnsFilterPort),
			from+"fib daddr type != local "+question+"53 redirect to :53")
	}
	return out
}

func dnsFilterInput(c model.Config) []string {
	ports := AccessPorts(c, api.ZoneAccessDns)
	if !model.DnsFiltering(c) || len(ports) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("iifname %s ct status dnat meta l4proto { tcp, udp } th dport %d ct original proto-dst 53 accept", quoted(ports), DnsFilterPort)}
}
