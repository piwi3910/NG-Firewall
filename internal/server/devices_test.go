package server

import (
	"net/netip"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/controllers"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/discover"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestDevices(t *testing.T) {
	c := model.Config{
		Zones:     []api.Zone{{Name: "inside", Interfaces: []string{"lan"}}},
		Devices:   []api.Device{{Name: "tablet", User: model.Ptr("kid"), Macs: &[]string{"02-00-00-00-00-0A"}, Kind: model.Ptr(api.DeviceKindTablet)}},
		Addresses: []api.Address{{Name: "kids", Type: api.AddressTypeDevice, Devices: &[]string{"tablet"}}, {Name: "other", Type: api.AddressTypeDevice, Devices: &[]string{"x"}}},
	}
	l := devices(c, []discover.Device{
		{MAC: "02:00:00:00:00:0a", Interface: "lan", Addresses: []string{"192.168.1.20"}, Hostname: "android-1", Kind: api.DeviceKindPhone, Connected: true, Private: true},
		{MAC: "00:11:22:33:44:55", Interface: "lan", Addresses: []string{"192.168.1.30"}, Hostname: "Chromecast", Name: "Living room TV"},
		{MAC: "00:11:22:33:44:66", Interface: "lan", Addresses: []string{"192.168.1.31"}, Hostname: "nas", Name: "nas-2"},
	}, []identity.Known{
		{Entry: identity.Entry{Addr: netip.MustParseAddr("192.168.1.30"), User: "ann"}, Source: "sign-in"},
		{Entry: identity.Entry{Addr: netip.MustParseAddr("10.9.0.2"), User: "bob"}, Source: "vpn"},
	})
	if len(l) != 4 {
		t.Fatalf("%+v", l)
	}
	by := map[string]api.DeviceStatus{}
	for _, d := range l {
		by[d.Addresses[0]] = d
	}
	tablet := by["192.168.1.20"]
	if *tablet.Name != "tablet" || *tablet.Kind != api.DeviceKindTablet || *tablet.User != "kid" || *tablet.Zone != "inside" || len(*tablet.Objects) != 1 || (*tablet.Objects)[0] != "kids" || !*tablet.PrivateAddress {
		t.Errorf("%+v", tablet)
	}
	if tv := by["192.168.1.30"]; *tv.Name != "Living room TV" || *tv.User != "ann" || *tv.Source != "sign-in" || tv.Objects != nil {
		t.Errorf("%+v", tv)
	}
	if n := by["192.168.1.31"]; *n.Name != "nas" {
		t.Errorf("%+v", n)
	}
	if v := by["10.9.0.2"]; *v.Name != "bob" || v.Mac != nil || v.Connected != nil {
		t.Errorf("%+v", v)
	}
}

// A device on two networks has an address that belongs to another name too.
func TestDeviceByHardwareFirst(t *testing.T) {
	c := model.Config{Devices: []api.Device{
		{Name: "old", Addresses: &[]string{"192.168.1.10"}},
		{Name: "screen", Macs: &[]string{"02:00:00:00:00:0a"}, Kind: model.Ptr(api.DeviceKindTablet)},
	}}
	d := devices(c, []discover.Device{{MAC: "02:00:00:00:00:0a", Interface: "lan", Addresses: []string{"192.168.20.10", "192.168.1.10"}, Kind: api.DeviceKindPhone}}, nil)[0]
	if *d.Device != "screen" || *d.Kind != api.DeviceKindTablet || d.DetectedKind == nil || *d.DetectedKind != api.DeviceKindPhone {
		t.Errorf("%+v", d)
	}
}

func TestDeviceFlows(t *testing.T) {
	a := netip.MustParseAddr
	me, nas, web, fw := a("192.168.1.20"), a("192.168.2.10"), a("203.0.113.80"), a("198.51.100.10")
	names := map[netip.Addr]*api.DeviceStatus{nas: {Name: model.Ptr("nas"), Mac: model.Ptr("00:11:22:33:44:66")}}
	streams := []diag.Stream{
		{Protocol: "tcp", Source: me, Dest: web, Target: web, SrcPort: 1, DstPort: 443, Sent: 10, Received: 1000},
		{Protocol: "tcp", Source: me, Dest: web, Target: web, SrcPort: 2, DstPort: 443, Sent: 10, Received: 1000},
		{Protocol: "tcp", Source: nas, Dest: me, Target: me, SrcPort: 3, DstPort: 22, Sent: 5000, Received: 1},
		{Protocol: "tcp", Source: me, Dest: fw, Target: nas, SrcPort: 4, DstPort: 8443, Sent: 1, Received: 1}, // a port forward
	}
	fs := deviceFlows(streams, map[netip.Addr]bool{me: true}, names, func(x diag.Stream) (string, string, string, string) {
		if x.Dest == web {
			return "out", "lan", "wan", "video"
		}
		return "", "", "", ""
	}, func(p netip.Addr) string {
		if p == nas {
			return "servers"
		}
		return ""
	})
	if len(fs) != 3 {
		t.Fatalf("%+v", fs)
	}
	if f := fs[0]; *f.PeerName != "nas" || f.ReceiveBitsPerSecond != 5000 || f.SendBitsPerSecond != 1 || *f.Interface != "servers" || f.Policy != nil {
		t.Errorf("%+v", f)
	}
	if f := fs[1]; f.Peer != "203.0.113.80" || f.Connections != 2 || f.ReceiveBitsPerSecond != 2000 || f.SendBitsPerSecond != 20 || *f.App != "video" || *f.Policy != "out" || *f.Interface != "wan" {
		t.Errorf("%+v", f)
	}
	if f := fs[2]; f.Peer != "192.168.2.10" || *f.PeerMac != "00:11:22:33:44:66" {
		t.Errorf("%+v", f)
	}
}

// A device that only a controller knows is on the network that its address is in.
func TestPlacedOnNetwork(t *testing.T) {
	places := map[string]controllers.Place{"02:00:00:00:00:0a": {Controller: "home", Equipment: "sw", Address: "127.0.0.9"}, "02:00:00:00:00:0b": {Controller: "home", Equipment: "sw"}}
	c := model.Config{Interfaces: []api.Interface{{Name: "lo", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeDhcp}}, Zones: []api.Zone{{Name: "Lan", Interfaces: []string{"lo"}}}}
	l := placed(nil, places, nil, located(c))
	if len(l) != 2 || model.Str(l[0].Interface) != "lo" || model.Str(l[0].Zone) != "Lan" || l[1].Interface != nil {
		t.Errorf("%+v", l)
	}
}

// The only port of a firewall that is tried out at home leads to the internet
// and to everything else.
func TestMapOfSharedNetwork(t *testing.T) {
	c := model.Config{Interfaces: []api.Interface{{Name: "lo", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeDhcp}}, Zones: []api.Zone{{Name: "Lan", Interfaces: []string{"lo"}}}}
	all := []controllers.Named{{Controller: "home", Facts: controllers.Facts{
		Equipment: []controllers.Equipment{{MAC: "02:00:00:00:00:01", Name: "sw", Kind: api.ControllerEquipmentKindSwitch, Address: "127.0.0.2", Up: true}},
		Clients:   []controllers.Client{{MAC: "02:00:00:00:00:0a", Equipment: "02:00:00:00:00:01", Port: "3"}},
	}}}
	m := networkMap(c, searched(c), known(c, all), nil, []string{"lo"})
	if len(m.Lines) != 1 || len(m.Networks) != 1 {
		t.Fatalf("%+v", m)
	}
	ports, equipment := wired(c, m.Networks, nil, all)
	if len(ports) != 1 || ports[0].Port != "lo" || ports[0].Interfaces[0] != "lo" || len(equipment) != 1 || model.Str(equipment[0].Root) != "lo" || equipment[0].Sure || len(equipment[0].Devices) != 1 {
		t.Errorf("%+v %+v", ports, equipment)
	}
	// Without a controller, the network of a provider shows no devices.
	if m := networkMap(c, searched(c), nil, nil, []string{"lo"}); len(m.Networks) != 0 {
		t.Errorf("%+v", m.Networks)
	}
}
