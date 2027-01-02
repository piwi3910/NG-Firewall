package shape

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestCommands(t *testing.T) {
	s := api.Shaping{Interface: "wan0", DownloadMbit: 900, UploadMbit: 400}
	plain := strings.Join(commands(s, nil), "\n")
	if !strings.Contains(plain, "dev wan0 root handle 1: cake bandwidth 400mbit") || strings.Contains(plain, "ctinfo") {
		t.Error(plain)
	}
	got := commands(s, []render.BandwidthPriority{{Mark: 0x2000, Class: "1:1"}})
	h := helper("wan0")
	// The mark of the connection is looked up first, and what has none is shaped too.
	for i, want := range []string{
		"prio 1 handle 1 matchall action ctinfo cpmark 0x487000 continue",
		"prio 2 handle 0x2000/0x487000 fw action skbedit priority 1:1 mark 0 pipe action mirred egress redirect dev " + h,
		"prio 3 handle 1 matchall action skbedit mark 0 pipe action mirred egress redirect dev " + h,
	} {
		if l := got[len(got)-3+i]; !strings.HasSuffix(l, want) {
			t.Errorf("%q, not %q", l, want)
		}
	}
}
