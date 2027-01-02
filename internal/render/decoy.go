package render

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// DecoyPorts are the ports that a decoy seems to offer, which are those that
// attackers try first. The rest stays silent, as behind a firewall.
var DecoyPorts = []int{21, 22, 23, 80, 443, 445, 1433, 3306, 3389, 5900, 8080}

func decoys(c model.Config) string {
	var out []string
	for _, a := range model.Decoys(c) {
		out = append(out, a.String())
	}
	if len(out) == 0 {
		return ""
	}
	slices.Sort(out)
	return "{ " + strings.Join(out, ", ") + " }"
}

// decoyRedirect sends connections with a decoy to the service that takes them.
// It comes before the port forwards, so none of them shows behind a decoy.
func (n *nft) decoyRedirect() {
	if d := decoys(n.c); d != "" {
		var ports []string
		for _, p := range DecoyPorts {
			ports = append(ports, strconv.Itoa(p))
		}
		n.line("    ip daddr %s tcp dport { %s } redirect to :%d", d, strings.Join(ports, ", "), model.DecoyPort)
		n.line("    ip daddr %s accept", d)
	}
}

// decoyInput keeps the services of the firewall away from the decoys, and
// lets in who was sent to the service that takes connections with them.
func (n *nft) decoyInput() {
	if d := decoys(n.c); d != "" {
		n.line("    %s", fmt.Sprintf("ct original ip daddr %s ct status dnat tcp dport %d accept", d, model.DecoyPort))
		n.line("    ip daddr %s icmp type echo-request accept", d)
		n.line("    ip daddr %s drop", d)
	}
}
