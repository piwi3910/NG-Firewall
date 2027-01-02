package model

import (
	"slices"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestTimezone(t *testing.T) {
	good := func() Config {
		return Config{System: api.System{Hostname: "fw"}, Dns: api.Dns{Forwarders: []string{"9.9.9.9"}}, Ntp: api.Ntp{Servers: []string{"pool.ntp.org"}}}
	}
	for z, ok := range map[string]bool{"": true, "UTC": true, "Asia/Dubai": true, "Asia/Nowhere": false, "Local": false, "../../etc/passwd": false} {
		c := good()
		c.System.Timezone = &z
		bad := slices.ContainsFunc(Validate(c), func(p api.Problem) bool { return slices.Contains(p.Path, "timezone") })
		if bad == ok {
			t.Errorf("%q: %v", z, bad)
		}
	}
	c := good()
	c.System.Timezone = Ptr("Asia/Dubai")
	if h := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).In(Location(c)).Hour(); h != 4 {
		t.Error(h)
	}
}
