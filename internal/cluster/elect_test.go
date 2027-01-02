package cluster

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// pair runs two members that hear each other, and stops when nothing changes.
func pair(t *testing.T, a, b view, failback bool) (view, view) {
	t.Helper()
	for range 10 {
		na := decide(0, a, &b, failback)
		// b already sees what a does, or not yet.
		seen := a
		if len(t.Name())%2 == 0 {
			seen.Holds = na
		}
		nb := decide(1, b, &seen, failback)
		for s := range na {
			if na[s] && nb[s] && !(a.Holds[s] && b.Holds[s]) {
				t.Fatalf("both took share %d: %+v %+v", s, a, b)
			}
		}
		if slices.Equal(na, a.Holds) && slices.Equal(nb, b.Holds) {
			return a, b
		}
		a.Holds, b.Holds = na, nb
	}
	t.Fatalf("no agreement: %+v %+v", a, b)
	return a, b
}

func v(holds string, failed0, failed1 int) view {
	return view{Holds: []bool{holds[0] == 'x', holds[1] == 'x'}, Failed: []int{failed0, failed1}}
}

func TestDecide(t *testing.T) {
	standby := func(x view) view { x.Standby = true; return x }
	settled := func(x view) view { x.Settled = true; return x }
	knows := func(x view) view { x.Knows = true; return x }
	cut := func(x view) view { x.Cut = true; return x }
	for i, c := range []struct {
		what     string
		a, b     view
		failback bool
		want     string // what a and b have in the end
	}{
		{"both start", v("--", 0, 0), v("--", 0, 0), false, "x--x"},
		{"both start with failback", v("--", 0, 0), v("--", 0, 0), true, "x--x"},
		{"a comes back and waits", v("--", 0, 0), v("xx", 0, 0), false, "--xx"},
		{"a comes back and is not settled", v("--", 0, 0), v("xx", 0, 0), true, "--xx"},
		{"a comes back and takes its share", settled(v("--", 0, 0)), settled(v("xx", 0, 0)), true, "x--x"},
		{"both worked alone", v("xx", 0, 0), v("xx", 0, 0), false, "x--x"},
		{"a was cut off", cut(v("xx", 0, 0)), v("xx", 0, 0), false, "--xx"},
		{"b was cut off", v("xx", 0, 0), cut(v("xx", 0, 0)), false, "xx--"},
		{"both were cut off", cut(v("xx", 0, 0)), cut(v("xx", 0, 0)), false, "x--x"},
		{"a was cut off and takes its share back", cut(settled(v("xx", 0, 0))), settled(v("xx", 0, 0)), true, "x--x"},
		{"a lost a cable for everything", v("x-", 1, 1), v("-x", 0, 0), false, "--xx"},
		{"a lost a cable for its share only", v("x-", 1, 0), v("-x", 0, 0), false, "--xx"},
		{"a lost a cable that only b needs", v("x-", 0, 1), v("-x", 0, 0), false, "x--x"},
		{"both lost the same", v("x-", 1, 1), v("-x", 1, 1), false, "x--x"},
		{"a on standby", standby(settled(v("x-", 0, 0))), knows(settled(v("-x", 0, 0))), true, "--xx"},
		{"a on standby before b has the connections", standby(settled(v("xx", 0, 0))), v("--", 0, 0), false, "xx--"},
		{"a on standby handed over, and b starts sharing again", standby(settled(v("--", 0, 0))), settled(v("xx", 0, 0)), true, "--xx"},
		{"a on standby lost a cable", standby(v("xx", 1, 1)), v("--", 0, 0), false, "--xx"},
		{"standby on both changes nothing", standby(v("x-", 0, 0)), standby(v("-x", 0, 0)), false, "x--x"},
	} {
		// The name decides which of two orders pair uses.
		for _, pad := range []string{"", "x"} {
			t.Run(fmt.Sprintf("%02d%s", i, pad), func(t *testing.T) {
				a, b := pair(t, c.a, c.b, c.failback)
				got := ""
				for _, h := range slices.Concat(a.Holds, b.Holds) {
					got += map[bool]string{true: "x", false: "-"}[h]
				}
				if got != c.want {
					t.Errorf("%s: %s, want %s", c.what, got, c.want)
				}
			})
		}
	}
	if got := decide(1, standby(v("--", 2, 2)), nil, false); !got[0] || !got[1] {
		t.Error("the last member does not do everything")
	}
}

func TestLateLookIsNoSilence(t *testing.T) {
	a := Agent{id: &peer.Identity{Fingerprint: "me"}, run: "r1", radio: &radio{In: make(chan packet, 9)}, conntrak: &tracker{}}
	a.plan.Secret, a.plan.Members = "s", []render.ClusterMember{{Key: "me"}, {Key: "you"}}
	a.holds = []bool{false, false}
	a.other.run, a.other.last = "r2", time.Now().Add(-5*time.Second)
	b := beat{Key: "you", Run: "r2", Number: 7, Heard: "r1", Members: []string{"me", "you"}, View: view{Holds: []bool{true, true}, Failed: []int{0, 0}}}
	a.radio.In <- packet{seal(b, "s"), time.Now()}
	if a.alive() {
		t.Fatal("alive too early")
	}
	// The kernel was slow, and the message waits in the queue.
	if a.look(); !a.alive() {
		t.Error("the other member looks silent")
	}
}
