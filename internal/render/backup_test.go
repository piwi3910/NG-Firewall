package render

import (
	"slices"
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
	c.Interfaces[0].Lldp = model.Ptr(true)
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "wwan0", Type: api.InterfaceTypeMobile, Mode: api.InterfaceModeNone})
	c.Ups = &api.Ups{Connection: model.Ptr(api.UpsConnectionUsb)}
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
	// A UPS at another machine needs no programs here.
	c.Ups = &api.Ups{Connection: model.Ptr(api.UpsConnectionNetwork), Server: model.Ptr("nas")}
	if slices.Contains(units(Render(c, objects.Contents{})), "ngfw-ups.service") {
		t.Error("ngfw-ups runs without a cable")
	}
}
