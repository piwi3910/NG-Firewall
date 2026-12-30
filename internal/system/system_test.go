package system

import (
	"slices"
	"testing"
)

func TestL2tpTunnels(t *testing.T) {
	out := `Session 5 in tunnel 7
  Peer session 5, tunnel 8
  interface name: office
  offset 0, peer offset 0
Session 9 in tunnel 9
  Peer session 9, tunnel 9
  interface name: other
`
	if got := l2tpTunnels(out, []string{"office", "eth0"}); !slices.Equal(got, []string{"7"}) {
		t.Errorf("got %v", got)
	}
}
