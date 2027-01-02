package controllers

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The program of Net-SNMP answers with the tables of a switch.
func TestSnmp(t *testing.T) {
	bin, err := exec.LookPath("snmpd")
	if err != nil {
		t.Skip("needs the package snmpd")
	}
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	_ = l.Close()
	d := t.TempDir()
	conf := []string{
		"createUser firewall SHA example-password AES example-password", "rwuser firewall priv", "rocommunity example-community",
		"sysName closet", "sysDescr Example Switch 24",
	}
	put := func(oid, kind, value string) { conf = append(conf, fmt.Sprintf("override %s %s %s", oid, kind, value)) }
	put(oidBridge, "octet_str", "0x02cc00000009")
	for i, n := range []string{"port1", "port2"} {
		put(fmt.Sprintf("%s.%d", oidPortIndex, i+1), "integer", fmt.Sprint(i+101))
		put(fmt.Sprintf("%s.%d", oidIfName, i+101), "octet_str", `"`+n+`"`)
		put(fmt.Sprintf("%s.%d", oidIfUp, i+101), "integer", "1")
		put(fmt.Sprintf("-rw %s.%d", oidIfOn, i+101), "integer", "1")
		put(fmt.Sprintf("%s.%d", oidPortVlan, i+1), "uinteger", []string{"1", "10"}[i])
	}
	put(oidVlanName+".1", "octet_str", `"default"`)
	put(oidVlanName+".10", "octet_str", `"office"`)
	put(oidVlanHosts+".1.2.0.0.0.0.1", "integer", "1")
	put(oidVlanHosts+".10.2.187.0.0.0.1", "integer", "2")
	put(oidVlanHosts+".10.2.187.0.0.0.2", "integer", "0")
	put(oidLldpPortID+".12", "octet_str", `"port2"`)
	for column, v := range map[int][2]string{4: {"integer", "4"}, 5: {"octet_str", "0x02cc00000007"}, 6: {"integer", "5"}, 7: {"octet_str", `"g1"`}, 9: {"octet_str", `"attic"`}, 12: {"octet_str", "0x20"}} {
		put(fmt.Sprintf("%s.%d.0.12.1", oidNear, column), v[0], v[1])
	}
	file := filepath.Join(d, "snmpd.conf")
	if err := os.WriteFile(file, []byte(strings.Join(conf, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	c := exec.Command(bin, "-f", "-Lo", "-C", "-c", file, "-p", filepath.Join(d, "pid"), "udp:"+addr)
	c.Env = append(os.Environ(), "SNMP_PERSISTENT_DIR="+d)
	c.Stdout, c.Stderr = &log, &log
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })

	x := api.Controller{Name: "x", Type: api.ControllerTypeSnmp, Address: addr, Key: model.Ptr("example-community")}
	var link Link
	for range 5 {
		if link, err = Open(t.Context(), x); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	link.Close()

	x.Key, x.Username, x.Password = nil, model.Ptr("firewall"), model.Ptr("example-password")
	if link, err = Open(t.Context(), x); err != nil {
		t.Fatalf("version 3: %v\n%s", err, log.String())
	}
	defer link.Close()
	f, err := link.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	e := f.Equipment[0]
	if e.Name != "closet" || e.MAC != "02:cc:00:00:00:09" || len(e.Ports) != 2 || e.Ports[0].ID != "port1" || !e.Ports[1].Up || e.Ports[0].VLAN != 0 || e.Ports[1].VLAN != 10 {
		t.Errorf("%+v", e)
	}
	if len(f.Clients) != 2 || f.network(10) == nil || f.network(10).Name != "office" {
		t.Errorf("%+v %+v", f.Clients, f.Networks)
	}
	for _, c := range f.Clients {
		if want := map[string]string{"02:00:00:00:00:01": "port1", "02:bb:00:00:00:01": "port2"}[c.MAC]; c.Port != want {
			t.Errorf("%s is at %s, not %s", c.MAC, c.Port, want)
		}
	}
	if n := f.Neighbours; len(n) != 1 || n[0] != (Neighbour{Equipment: "02:cc:00:00:00:09", Port: "port2", MAC: "02:cc:00:00:00:07", Name: "attic", FarPort: "g1", Kind: "switch"}) {
		t.Errorf("%+v", n)
	}
	found, err := link.Check(t.Context(), f, needs)
	if err != nil || len(found) != 1 {
		t.Errorf("%v %+v", err, found)
	}
	for _, y := range found {
		if y.Fix != nil {
			t.Errorf("%s would change the switch", y.ID)
		}
	}
	off := func(x api.Controller) error {
		return New(filepath.Join(d, "state.json")).Switch(t.Context(), x, needs, "port2", false)
	}
	if err := off(api.Controller{Name: "x", Type: x.Type, Address: addr, Key: model.Ptr("example-community")}); err == nil || !strings.Contains(err.Error(), "right to write") {
		t.Errorf("a community that may only read: %v", err)
	}
	if err := off(x); err != nil {
		t.Errorf("turning a port off: %v", err)
	}
	if f, err = link.Facts(t.Context()); err != nil || f.Equipment[0].Ports[1].Enabled || !f.Equipment[0].Ports[0].Enabled {
		t.Errorf("%v %+v", err, f.Equipment)
	}
	x.Password = model.Ptr("another-password")
	if _, err := Open(t.Context(), x); err == nil || strings.Contains(err.Error(), "another-password") {
		t.Errorf("a wrong password: %v", err)
	} else {
		t.Log(err)
	}
}
