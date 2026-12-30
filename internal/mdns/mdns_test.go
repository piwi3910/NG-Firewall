package mdns

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestGuardStopsLoops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &guard{sent: map[[33]byte]time.Time{}}
		g.add(2, []byte("question"))
		if !g.returned(2, []byte("question")) {
			t.Error("a packet that came back is repeated again")
		}
		if g.returned(3, []byte("question")) || g.returned(2, []byte("answer")) {
			t.Error("another packet is held back")
		}
		time.Sleep(2 * time.Second)
		if g.returned(2, []byte("question")) {
			t.Error("a later question is held back")
		}
	})
}
