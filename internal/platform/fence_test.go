package platform

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestFence(t *testing.T) {
	lines := func(a render.Attachment) string {
		var out []string
		for _, c := range fence("ctr-1", a, "action pass") {
			out = append(out, strings.Join(c, " "))
		}
		return strings.Join(out, "\n")
	}
	a := render.Attachment{Bridge: "apps", MAC: "02:00:00:00:00:01", Address: "192.168.50.10/24", Apart: true}
	own := lines(a)
	for _, want := range []string{"arp_sip 192.168.50.10 action pass", "src_ip 192.168.50.10 action pass", "src_port 67 action drop", "type 134 action drop", "01:80:c2:00:00:00"} {
		if !strings.Contains(own, want) {
			t.Errorf("%q is missing in\n%s", want, own)
		}
	}
	if !strings.HasSuffix(own, "protocol all prio 14 matchall action drop") {
		t.Errorf("the rest passes:\n%s", own)
	}
	a.Free = true
	// Also a router is no DHCP server and announces no routes.
	if free := lines(a); strings.Contains(free, "src_ip") || !strings.Contains(free, "src_port 67 action drop") || !strings.Contains(free, "type 134") || !strings.HasSuffix(free, "matchall action pass") {
		t.Errorf("a machine with other addresses:\n%s", free)
	}
}
