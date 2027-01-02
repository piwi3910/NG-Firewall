package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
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
	for _, u := range []string{"ModemManager.service", "kvguard-ups.service", "kvguard-ups-driver.service", "kvguard-ups-snmp.service"} {
		if slices.Contains(units(before), u) {
			t.Errorf("%s runs without a need", u)
		}
	}
	c.Interfaces[0].Lldp = model.Ptr(true)
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "wwan0", Type: api.InterfaceTypeMobile, Mode: api.InterfaceModeNone})
	c.Ups = &api.Ups{Connection: model.Ptr(api.UpsConnectionUsb)}
	r := Render(c, objects.Contents{})
	for _, u := range []string{"ModemManager.service", "kvguard-ups.service", "kvguard-ups-driver.service"} {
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
	if slices.Contains(units(Render(c, objects.Contents{})), "kvguard-ups.service") {
		t.Error("kvguard-ups runs without a cable")
	}
}

func TestUpsOnTheNetwork(t *testing.T) {
	c := home()
	c.Ups = &api.Ups{Connection: model.Ptr(api.UpsConnectionSnmp), Server: model.Ptr("192.168.1.6"), Username: model.Ptr("fw"), Password: model.Ptr("long-enough")}
	r := Render(c, objects.Contents{})
	if u := units(r); !slices.Contains(u, "kvguard-ups.service") || !slices.Contains(u, "kvguard-ups-snmp.service") || slices.Contains(u, "kvguard-ups-driver.service") {
		t.Error("wrong services:", u)
	}
	f := r.Files[GeneratedDir+"/ups.conf"]
	if f.Mode != 0o640 || f.Group != "nut" {
		t.Errorf("who can read the passwords: %o %q", f.Mode, f.Group)
	}
	contains(t, f.Content, `driver = "snmp-ups"`, `port = "192.168.1.6:161"`, `snmp_version = "v3"`, `secLevel = "authPriv"`, `secName = "fw"`, `authProtocol = "SHA"`, `authPassword = "long-enough"`, `privProtocol = "AES"`, `privPassword = "long-enough"`)

	c.Ups.Server = model.Ptr("[2001:db8::6]:1161")
	c.Ups.Authentication, c.Ups.Encryption = model.Ptr(api.UpsAuthenticationSha256), model.Ptr(api.UpsEncryptionNone)
	s := Render(c, objects.Contents{}).Files[GeneratedDir+"/ups.conf"].Content
	contains(t, s, `port = "udp6:[2001:db8::6]:1161"`, `authProtocol = "SHA256"`, `secLevel = "authNoPriv"`)
	if strings.Contains(s, "priv") {
		t.Error("encrypts without a wish:", s)
	}

	c.Ups = &api.Ups{Connection: model.Ptr(api.UpsConnectionSnmp), Server: model.Ptr("ups.lan"), SnmpVersion: model.Ptr(api.UpsSnmpVersionV1), Community: model.Ptr("public")}
	s = Render(c, objects.Contents{}).Files[GeneratedDir+"/ups.conf"].Content
	contains(t, s, `snmp_version = "v1"`, `community = "public"`)
	if strings.Contains(s, "sec") {
		t.Error("a user of version 3 with version 1:", s)
	}
}
