package render

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// WebCookie has the session of the web interface. With this prefix, browsers only
// take it from the host itself, but from and to every port of it.
const WebCookie = "__Host-ngfw"

// webPorts are where the firewall answers for the web interface.
func webPorts(c model.Config) []int {
	if p := model.WebPort(c); p != 443 {
		return []int{p, model.WebRedirectPort}
	}
	return []int{443}
}

func ports(l []int) string {
	var out []string
	for _, p := range l {
		out = append(out, strconv.Itoa(p))
	}
	return strings.Join(out, ", ")
}

// webRedirect sends port 443 to the service that redirects browsers to the web
// interface. It comes last, so everything published there goes first.
func webRedirect(c model.Config) []string {
	var out []string
	for _, z := range c.Zones {
		if len(z.Interfaces) > 0 && model.RedirectsToWeb(c, z) {
			out = append(out, fmt.Sprintf("iifname %s fib daddr type local tcp dport 443 redirect to :%d", quoted(z.Interfaces), model.WebRedirectPort))
		}
	}
	return out
}

// webRedirectHere does the same for programs on the firewall. An update is judged by
// the version before it, which looks for the web interface at https://127.0.0.1.
func (n *nft) webRedirectHere() {
	if model.WebPort(n.c) == 443 {
		return
	}
	n.line("  chain web_here {")
	n.line("    type nat hook output priority -100; policy accept;")
	n.line("    ip daddr 127.0.0.1 tcp dport 443 redirect to :%d", model.WebRedirectPort)
	n.line("  }")
}
