package server

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestPortsTellWhetherXDPIsInUse(t *testing.T) {
	port := func(name string) api.HardwarePort {
		return api.HardwarePort{Name: name, Offloads: &[]api.HardwareOffload{{Name: "rss", State: "active"}, {Name: "xdp", State: "available"}}}
	}
	ports := []api.HardwarePort{port("eth0"), port("eth1"), port("eth2")}
	got := withXDP(ports, []api.ThreatPort{{Name: "eth0", Early: true}, {Name: "eth1", Reason: model.Ptr("the driver refused")}})
	for n, want := range []api.HardwareOffloadState{"active", "available", "available"} {
		if x := (*got[n].Offloads)[1]; x.State != want || (x.Text != nil) != (n == 1) {
			t.Errorf("%s: %+v", got[n].Name, x)
		}
	}
	if (*ports[0].Offloads)[1].State != "available" {
		t.Error("changed what the monitor keeps")
	}
}
