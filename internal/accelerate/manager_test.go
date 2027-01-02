package accelerate

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestReserve(t *testing.T) {
	key := func(b string) *string { return model.Ptr(model.WireguardPublic(b)) }
	a, b := "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEE=", "cAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEE="
	line := func(ip string) *[]api.SdwanSiteLine { return &[]api.SdwanSiteLine{{Number: "1", Address: &ip}} }
	c := model.Config{Sdwan: &api.Sdwan{Name: model.Ptr("here"), PrivateKey: &a, Acceleration: &api.Acceleration{Enabled: model.Ptr(true)},
		Lines: &[]api.SdwanLine{{Name: "l", Interface: "eth0", Number: model.Ptr(1)}},
		Sites: &[]api.SdwanSite{{Name: "here", PublicKey: key(a), Direct: model.Ptr(true), Lines: line("192.0.2.1")}, {Name: "there", PublicKey: key(b), Direct: model.Ptr(true), Lines: line("192.0.2.2")}}}}
	if !model.Accelerates(c) {
		t.Fatal("the configuration does not accelerate")
	}
	m := NewManager("/nowhere")
	leads := false
	m.Leads = func() bool { return leads }
	m.Running(c)
	if s := m.Status(); !s.Enabled || s.Reserve == nil || m.active {
		t.Errorf("in reserve: %+v", s)
	}
	leads = true
	m.Running(c)
	if s := m.Status(); !s.Enabled || s.Reserve != nil || !m.active || len(s.Sites) != 1 {
		t.Errorf("at work: %+v", s)
	}
}
