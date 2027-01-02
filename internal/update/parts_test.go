package update

import (
	"runtime"
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
)

func TestTellOnce(t *testing.T) {
	var got []string
	events.Subscribe(func(e events.Event) { got = append(got, e.Kind+" "+e.Name) })
	release := func(version string) *found {
		return &found{Manifest: Manifest{Version: version, Architecture: runtime.GOARCH}}
	}
	s := State{Systems: []System{{Name: "a", Version: "0.1.5"}}}
	told := map[string]string{}
	expect := func(what string, m *Manager, d Debian, want ...string) {
		t.Helper()
		got = nil
		if changed := m.tellNew(s, d, told); changed != (len(want) > 0) || !slices.Equal(got, want) {
			t.Errorf("%s: %v, changed %v", what, got, changed)
		}
	}
	fixes := Debian{Packages: []Package{{Name: "zstd", To: "2", Security: true}}}
	expect("the first look", &Manager{online: release("0.2.1")}, fixes, "update-available base OS", "update-available 0.2.1")
	// An update starts the control service again, which knows only what is in told.
	expect("after a start", &Manager{online: release("0.2.1")}, fixes)
	expect("without an answer", &Manager{}, Debian{})
	expect("with an answer again", &Manager{online: release("0.2.1")}, fixes)
	expect("one the channel leaves out", &Manager{online: release("0.2.1"), held: release("0.2.2")}, fixes, "update-held 0.2.2")
	s.Live = &Live{From: "0.1.5", To: "0.2.3"}
	expect("while it is installed", &Manager{online: release("0.2.3")}, fixes)
	s.Live = nil
	expect("when that was undone", &Manager{online: release("0.2.3")}, fixes, "update-available 0.2.3")
	s.Systems[0].Version = "0.3.0"
	expect("an older one", &Manager{online: release("0.2.9")}, fixes)
}

func TestModuleVersion(t *testing.T) {
	for _, x := range [][3]string{
		{"9bba745f28e5", "0.2.3+m202701010604", "9bba745f28e5 (0.2.3+m202701010604)"},
		{"", "0.2.3", "0.2.3"},
		{"0.2.3", "0.2.3", "0.2.3"},
	} {
		if got := moduleVersion(x[0], x[1]); got != x[2] {
			t.Errorf("%q and %q: %q", x[0], x[1], got)
		}
	}
}
