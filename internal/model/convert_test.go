package model

import (
	"fmt"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Speed limits per device become bandwidths and policies in front of the others.
func TestDeviceLimitsBecomePolicies(t *testing.T) {
	c := ready()
	c.Devices = []api.Device{{Name: "tablet", Addresses: &[]string{"192.168.1.30"}}, {Name: "tv", Addresses: &[]string{"192.168.1.31"}}}
	c.Addresses = []api.Address{{Name: "nas", Type: "static", Values: &[]string{"192.168.1.9"}}}
	c.Tags = &[]api.Tag{{Name: "bulk", Number: 1}}
	c.Policies = []api.Policy{{Name: "out", From: "inside", To: "outside", Action: "allow"}}
	c.DeviceLimits = &[]api.DeviceLimit{
		{Name: "kids", Devices: &[]string{"tablet"}, With: &[]string{"outside"}, DownloadMbit: ptr(20), UploadMbit: ptr(5)},
		{Name: "more", Devices: &[]string{"tablet", "tv"}, Addresses: &[]string{"nas"}, UploadMbit: ptr(5)},
		{Name: "guests", Zones: &[]string{"inside"}, Tags: &[]string{"bulk"}, DownloadMbit: ptr(9), Disabled: ptr(true)},
	}
	Modernize(&c)
	if p := Validate(c); len(p) > 0 || Legacy(c) {
		t.Fatal(p)
	}
	got := ""
	for _, p := range c.Policies {
		side := "sender"
		if forReceiver(p) {
			side = "receiver"
		}
		got += fmt.Sprintln(p.Name, p.From, ">", p.To, List(p.Sources), List(p.Destinations), List(p.Tags), Str(p.Bandwidth), side, Bool(p.Disabled))
	}
	if want := `kids  > outside [tablet] [] [] kids sender false
kids-in outside >  [] [tablet] [] kids receiver false
more-tablet  >  [tablet] [] [] more-tablet sender false
more-tablet-in  >  [] [tablet] [] more-tablet receiver false
more-tv  >  [tv] [] [] more-tv sender false
more-tv-in  >  [] [tv] [] more-tv receiver false
more  >  [nas] [] [] more sender false
more-in  >  [] [nas] [] more receiver false
guests inside >  [] [] [bulk] guests sender true
guests-in  > inside [] [] [bulk] guests receiver true
out inside > outside [] [] []  sender false
`; got != want {
		t.Errorf("got\n%s", got)
	}
	if b := (*c.Bandwidths)[0]; *b.DownloadMbit != 20 || *b.UploadMbit != 5 || *b.Share != api.BandwidthShareTogether {
		t.Error(asJSON(t, b))
	}
	again := Clone(c)
	Modernize(&again)
	if asJSON(t, again) != asJSON(t, c) {
		t.Error("a second time changes more")
	}
}

// However many limits there were, the result is valid.
func TestManyDeviceLimits(t *testing.T) {
	for _, n := range []int{20, 200} {
		c := ready()
		var names []string
		var ls []api.DeviceLimit
		for i := range n {
			d := fmt.Sprintf("d%d", i)
			names = append(names, d)
			c.Devices = append(c.Devices, api.Device{Name: d, Addresses: &[]string{fmt.Sprintf("192.168.1.%d", i+2)}})
			if n > 20 {
				ls = append(ls, api.DeviceLimit{Name: d, Devices: &[]string{d}, UploadMbit: ptr(i + 1)})
			}
		}
		if n == 20 {
			ls = []api.DeviceLimit{{Name: "all", Devices: &names, UploadMbit: ptr(5)}}
		}
		c.DeviceLimits = &ls
		Modernize(&c)
		if p := Validate(c); len(p) > 0 {
			t.Errorf("%d: %v", n, p)
		}
		if on := UsedBandwidths(Effective(c)); n == 20 && len(on) != 2 || n > 20 && len(on) != maxBandwidths {
			t.Errorf("%d: %d in use", n, len(on))
		}
	}
}

// The switch for XDP moved from threat blocking to the ports.
func TestEarlyDropMovesToThePorts(t *testing.T) {
	off, auto := api.ThreatBlockingEarlyDropOff, api.ThreatBlockingEarlyDropAuto
	ports := func() []api.Interface {
		return []api.Interface{{Name: "eth0", Type: "ethernet"}, {Name: "eth1", Type: "ethernet", Xdp: ptr(api.InterfaceXdpNative)}, {Name: "v7", Type: "vlan"}}
	}
	old := api.ThreatBlocking{EarlyDrop: &off}
	c := Config{Interfaces: ports(), ThreatBlocking: &old}
	Modernize(&c)
	if c.ThreatBlocking.EarlyDrop != nil || c.Interfaces[0].Xdp == nil || *c.Interfaces[0].Xdp != "off" || *c.Interfaces[1].Xdp != "native" || c.Interfaces[2].Xdp != nil {
		t.Errorf("%+v", c.Interfaces)
	}
	if old.EarlyDrop == nil {
		t.Error("changed the configuration of somebody else")
	}
	c = Config{Interfaces: ports(), ThreatBlocking: &api.ThreatBlocking{EarlyDrop: &auto}}
	Modernize(&c)
	if c.ThreatBlocking.EarlyDrop != nil || c.Interfaces[0].Xdp != nil {
		t.Errorf("%+v", c.Interfaces)
	}
	c = Config{ThreatBlocking: &api.ThreatBlocking{EarlyDrop: &off}}
	Modernize(&c)
	if c.ThreatBlocking.EarlyDrop == nil {
		t.Error("a configuration without ports lost the switch")
	}
}
