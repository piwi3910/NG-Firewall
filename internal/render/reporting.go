package render

import "github.com/azrtydxb/Kuvryn-Guard/internal/model"

// AppsSocket is where the classifier tells which servers are used.
const AppsSocket = "/run/kvguard-apps/control.sock"

// StoppedFor is how long the packets of a connection that was ended are refused.
// Otherwise it would go on as a connection without a known app.
const StoppedFor = "5m"

// StoppedSet names the set with connections that were ended.
func StoppedSet(v4 bool) string {
	if v4 {
		return "stopped4"
	}
	return "stopped6"
}

func (n *nft) stoppedSets() {
	if !model.Reports(n.c) {
		return
	}
	for _, v4 := range []bool{true, false} {
		typ := "ipv6_addr"
		if v4 {
			typ = "ipv4_addr"
		}
		n.line("  set %s { type %s . %s . inet_proto . inet_service . inet_service; flags timeout; timeout %s; size 65535; }", StoppedSet(v4), typ, typ, StoppedFor)
	}
}

// endStopped tells the side that opened a connection which was ended that it is over.
func (n *nft) endStopped() {
	if !model.Reports(n.c) {
		return
	}
	for _, x := range []struct {
		ip string
		v4 bool
	}{{"ip", true}, {"ip6", false}} {
		match := x.ip + " saddr . " + x.ip + " daddr . meta l4proto . th sport . th dport @" + StoppedSet(x.v4)
		n.line("    meta l4proto tcp %s reject with tcp reset", match)
		n.line("    meta l4proto udp %s reject", match)
	}
}
