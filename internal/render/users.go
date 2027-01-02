package render

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// PolicyUsers is the key under which the contents hold the addresses of the
// users of a policy. No object can have such a name.
func PolicyUsers(policy string) string { return "users of " + policy }

func userSet(v4 bool, policy string) string {
	if v4 {
		return "u4_" + policy
	}
	return "u6_" + policy
}

// UserMACs lists the hardware addresses of the devices of a policy's users.
func UserMACs(c model.Config, p api.Policy) []string {
	var out []string
	for _, d := range c.Devices {
		if model.Str(d.User) == "" || !identity.Matches(c, model.List(p.Users), *d.User, nil) {
			continue
		}
		for _, m := range model.List(d.Macs) {
			if mac, err := net.ParseMAC(m); err == nil {
				out = append(out, mac.String())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// userSets writes the sets that say which traffic belongs to the users of a
// policy: hardware addresses on networks of this firewall, and IP addresses
// for sign-ins, VPN clients and devices behind other routers.
func (n *nft) userSets() {
	for _, p := range model.UserPolicies(n.c) {
		n.line("  set um_%s {", p.Name)
		n.line("    type ether_addr")
		if macs := UserMACs(n.c, p); len(macs) > 0 {
			n.line("    elements = { %s }", strings.Join(macs, ", "))
		}
		n.line("  }")
		for _, v4 := range []bool{true, false} {
			typ := "ipv6_addr"
			if v4 {
				typ = "ipv4_addr"
			}
			n.line("  set %s {", userSet(v4, p.Name))
			n.line("    type %s", typ)
			n.line("    flags interval")
			if rs := ipset.Family(n.contents[PolicyUsers(p.Name)], v4); len(rs) > 0 {
				n.line("    elements = { %s }", elements(rs))
			}
			n.line("  }")
		}
	}
}

func updateUserSets(b *strings.Builder, c model.Config, contents objects.Contents) {
	for _, p := range model.UserPolicies(c) {
		for _, v4 := range []bool{true, false} {
			fmt.Fprintf(b, "flush set %s %s\n", Table, userSet(v4, p.Name))
			if rs := ipset.Family(contents[PolicyUsers(p.Name)], v4); len(rs) > 0 {
				fmt.Fprintf(b, "add element %s %s { %s }\n", Table, userSet(v4, p.Name), elements(rs))
			}
		}
	}
}

// userGate returns the name of the chain for the rules of a policy. A policy
// with users first gets a chain that lets only their traffic on to it.
func (n *nft) userGate(p api.Policy) string { return n.gate(p, "") }

func (n *nft) gate(p api.Policy, prefix string) string {
	if len(model.List(p.Users)) == 0 {
		return prefix + "policy_" + p.Name
	}
	rules := prefix + "users_" + p.Name
	n.line("  chain %spolicy_%s {", prefix, p.Name)
	n.line("    ether saddr @um_%s goto %s", p.Name, rules)
	n.line("    ip saddr @%s goto %s", userSet(true, p.Name), rules)
	n.line("    ip6 saddr @%s goto %s", userSet(false, p.Name), rules)
	n.line("  }")
	return rules
}

// fromUsers writes the matches for the users of a policy, for places where the
// policy has no chain of its own. No users match everything.
func fromUsers(policy string, users *[]string, hardware bool) []string {
	if len(model.List(users)) == 0 {
		return []string{""}
	}
	policy = model.PolicyOf(policy)
	out := []string{"ip saddr @" + userSet(true, policy) + " ", "ip6 saddr @" + userSet(false, policy) + " "}
	if hardware {
		out = append(out, "ether saddr @um_"+policy+" ")
	}
	return out
}
