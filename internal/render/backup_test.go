package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

func units(r Rendered) []string {
	var out []string
	for _, u := range r.Units {
		out = append(out, u.Name)
	}
	return out
}

func TestBackup(t *testing.T) {
	c := home()
	before := Render(c, objects.Contents{})
	for _, u := range []string{"ModemManager.service", "ngfw-ups.service", "ngfw-ups-driver.service"} {
		if slices.Contains(units(before), u) {
			t.Errorf("%s runs without a need", u)
		}
	}
	if strings.Contains(before.Ruleset(nil), "limit_") || strings.Contains(before.Ruleset(nil), "0x00200000") {
		t.Error("rules for limits without limits")
	}
	c.Interfaces[0].Lldp = model.Ptr(true)
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "wwan0", Type: api.InterfaceTypeMobile, Mode: api.InterfaceModeNone})
	c.Ups = &api.Ups{Connection: model.Ptr(api.UpsConnectionUsb)}
	c.Devices = []api.Device{{Name: "tv", Macs: &[]string{"02:00:00:00:00:01"}, Addresses: &[]string{"192.168.1.30"}}}
	c.DeviceLimits = &[]api.DeviceLimit{
		{Name: "slow", Devices: &[]string{"tv"}, DownloadMbit: model.Ptr(8)},
		{Name: "all", Zones: &[]string{"in"}, UploadMbit: model.Ptr(100)},
		{Name: "off", Disabled: model.Ptr(true), Zones: &[]string{"in"}, UploadMbit: model.Ptr(1)}}
	r := Render(c, objects.Contents{})
	for _, u := range []string{"ModemManager.service", "ngfw-ups.service", "ngfw-ups-driver.service"} {
		if !slices.Contains(units(r), u) {
			t.Errorf("%s does not run", u)
		}
	}
	contains(t, r.Files[NetworkDir+"/"+FilePrefix+"eth0.network"].Content, "LLDP=yes\nEmitLLDP=nearest-bridge\n")
	contains(t, r.Files[NetworkDir+"/"+FilePrefix+"eth1.network"].Content, "LLDP=no\n")
	contains(t, r.Files[NetworkDir+"/"+FilePrefix+"wwan0.network"].Content, "ActivationPolicy=manual\n", "KeepConfiguration=yes\n")
	contains(t, r.Files[GeneratedDir+"/ups.conf"].Content, "driver = \"usbhid-ups\"\n")
	rules := r.Ruleset([]string{"eth0"})
	contains(t, rules, "limit limit_down_slow.tv { rate over 1000000 bytes/second burst 262144 bytes; }",
		"ip daddr @at4_tv goto limit_down_slow.tv", "ip daddr 192.168.1.30 goto limit_down_slow.tv", "ip6 daddr @at6_tv goto limit_down_slow.tv",
		"update @limit_up_all.4 { ip saddr limit rate over 12500000 bytes/second burst 3125000 bytes } drop", "meta mark and 0x00200000 == 0")
	if strings.Contains(rules, "_off") {
		t.Error("a limit that is off has rules")
	}
	// The first limit that names a device decides.
	if strings.Index(rules, "goto limit_down_slow.tv") > strings.Index(rules, "goto limit_down_all") {
		t.Error("wrong order")
	}
	// A UPS at another machine needs no programs here.
	c.Ups = &api.Ups{Connection: model.Ptr(api.UpsConnectionNetwork), Server: model.Ptr("nas")}
	if slices.Contains(units(Render(c, objects.Contents{})), "ngfw-ups.service") {
		t.Error("ngfw-ups runs without a cable")
	}
}
