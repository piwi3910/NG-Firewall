package identity

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestKeep(t *testing.T) {
	file := filepath.Join(t.TempDir(), "identities.json")
	m := New(func() {})
	m.Keep(file)
	m.Set("vpn", []Entry{{Addr: netip.MustParseAddr("10.8.0.2"), User: "sara", Groups: []string{"family"}}})

	changes := 0
	next := New(func() { changes++ })
	next.Keep(file)
	l := next.All(model.Config{})
	if len(l) != 1 || l[0].User != "sara" || l[0].Source != "vpn" || l[0].Groups[0] != "family" {
		t.Fatalf("after a restart: %+v", l)
	}
	next.Set("vpn", entries(l))
	if changes != 0 {
		t.Error("the same entries count as a change")
	}
	next.Set("vpn", nil)
	if changes != 1 || len(next.All(model.Config{})) != 0 {
		t.Error("an entry that ended stays")
	}
}

func entries(l []Known) (out []Entry) {
	for _, k := range l {
		out = append(out, k.Entry)
	}
	return out
}
