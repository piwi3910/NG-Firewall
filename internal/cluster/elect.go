package cluster

import "github.com/azrtydxb/Kuvryn-Guard/internal/render"

// view is what one member says about itself. Work is split into one share for
// each member: what that member serves while all of them work.
type view struct {
	Holds   []bool `json:"holds"`   // the shares it serves now
	Failed  []int  `json:"failed"`  // for each share, how many ports it needs have no connection
	Standby bool   `json:"standby"` // an administrator took its work away
	Settled bool   `json:"settled"` // has been in touch long enough to take work back
	Knows   bool   `json:"knows"`   // has the connections of the other member
	// Cut says that it was alone with all of its ports disconnected, so what it
	// holds went on without it.
	Cut bool `json:"cut"`
}

// cost is what speaks against v for a share. A member on standby keeps its work
// until the other one has the connections, because nothing is broken.
func (v view) cost(share int, other view) int {
	c := v.Failed[share]
	if v.Standby && (other.Knows || !v.Holds[share]) {
		c += 1000
	}
	return c
}

// decide says which shares member self serves next. other is nil while the
// other member is silent.
//
// Both members run this on the same facts. A share moves in two steps: the one
// that has it lets go, and only when the other sees that, it takes over. So an
// address is not on both, unless the two cannot hear each other at all.
func decide(self int, me view, other *view, failback bool) []bool {
	out := make([]bool, len(me.Holds))
	for s := range out {
		if other == nil {
			out[s] = true
			continue
		}
		mine, theirs := me.cost(s, *other), other.cost(s, me)
		// The owner of a share is the member with the same number.
		owner := me
		if s != self {
			owner = *other
		}
		var better bool // this member
		switch {
		case mine != theirs:
			better = mine < theirs
		case me.Holds[s] && other.Holds[s] && me.Cut != other.Cut:
			better = !me.Cut
		case me.Holds[s] == other.Holds[s]:
			better = s == self
		case failback && owner.Settled:
			better = s == self
		default:
			better = me.Holds[s]
		}
		out[s] = better && (me.Holds[s] || !other.Holds[s])
	}
	return out
}

// failed counts for each share the ports that up does not list.
func failed(p render.ClusterPlan, up func(string) bool) []int {
	out := make([]int, len(p.Members))
	for s, m := range p.Members {
		for _, port := range m.Ports {
			if !up(port) {
				out[s]++
			}
		}
	}
	return out
}
