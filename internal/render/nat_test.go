package render_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestNatConditions(t *testing.T) {
	r := result(t, `
address office type static value 192.168.1.0/28 value 2001:db8:5::/64
address nobody type dynamic
service mail protocol tcp port 25 port 465-587

source-nat vpn to outside destination office keep
source-nat mail to outside source office destination partners service mail address 198.51.100.9
source-nat none to outside destination nobody
destination-nat mail from outside protocol tcp port mail target 192.168.1.9 source partners source office
`, "10.66.0.0/16")
	rules := r.Ruleset(nil)
	has(t, rules, `meta nfproto ipv4 ip daddr @a4_office return`, `meta nfproto ipv6 ip6 daddr @a6_office return`,
		`ip saddr @a4_office ip daddr @a4_partners tcp dport { 25, 465-587 } snat ip to 198.51.100.9`,
		`meta nfproto ipv4 ip daddr @a4_nobody masquerade`,
		`ip saddr @a4_partners tcp dport { 25, 465-587 } dnat ip to 192.168.1.9`)
	loads(t, rules)
	for _, l := range strings.Split(rules, "\n") {
		if strings.Contains(l, " dnat ip to 192.168.1.9") && !strings.Contains(l, "ip saddr @a4_") {
			t.Errorf("for everybody: %s", l)
		}
	}
	for _, bad := range []string{
		"destination-nat x from outside protocol tcp port ask target 192.168.1.9\nservice ask protocol udp port 53",
		"destination-nat x from outside protocol tcp port gone target 192.168.1.9",
		"destination-nat x from outside protocol tcp port two target 192.168.1.9 target-port 80\nservice two protocol tcp port 1 port 2",
		"source-nat x to outside keep address 198.51.100.9",
		"source-nat x to outside inside-prefix fd00:1::/56 outside-prefix 2001:db8:1::/56 service web",
	} {
		if len(model.Validate(config(t, bad))) == 0 {
			t.Errorf("allowed: %s", bad)
		}
	}
}
