package mobile

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestDefaults(t *testing.T) {
	all, live, err := defaults([]byte(`[{"dst":"default","gateway":"203.0.113.1","dev":"eth0","flags":["linkdown"]},
		{"dst":"default","dev":"ppp0","flags":[]},{"dst":"default","dev":"wwan0","metric":200000,"flags":[]},
		{"dst":"default","nexthops":[{"dev":"eth1","flags":["dead","linkdown"]},{"dev":"eth2","flags":[]}]}]`), []string{"wwan0"})
	if err != nil || !slices.Equal(all, []string{"eth0", "ppp0", "eth1", "eth2"}) || !slices.Equal(live, []string{"ppp0", "eth2"}) {
		t.Error(all, live, err)
	}
	if all, live, err := defaults([]byte("[]"), nil); err != nil || len(all)+len(live) > 0 {
		t.Error(all, live, err)
	}
}

func TestModem(t *testing.T) {
	m := modem{modem: props{
		"State":              dbus.MakeVariant(int32(11)),
		"Ports":              dbus.MakeVariant([][]any{{"cdc-wdm0", uint32(6)}, {"wwan0", uint32(2)}, {"ttyUSB0", uint32(3)}}),
		"Manufacturer":       dbus.MakeVariant("Quectel"),
		"Model":              dbus.MakeVariant("RM520N"),
		"AccessTechnologies": dbus.MakeVariant(uint32(1<<14 | 1<<15)),
		"SignalQuality":      dbus.MakeVariant([]any{uint32(64), true}),
	}, gpp: props{"OperatorName": dbus.MakeVariant("du")}}
	if !m.has("wwan0") || m.has("ttyUSB0") || m.has("wwan1") {
		t.Error("ports")
	}
	var s api.MobileStatus
	m.describe(&s)
	if *s.Model != "Quectel RM520N" || *s.Operator != "du" || *s.Technology != "5G" || *s.SignalPercent != 64 {
		t.Errorf("%+v", s)
	}
}

func TestBearer(t *testing.T) {
	ip := func(method uint32) props {
		return props{"Interface": dbus.MakeVariant("wwan0"), "Ip4Config": dbus.MakeVariant(props{
			"method": dbus.MakeVariant(method), "address": dbus.MakeVariant("10.1.2.3"), "prefix": dbus.MakeVariant(uint32(29)), "mtu": dbus.MakeVariant(uint32(1500))})}
	}
	if b, err := read(ip(methodStatic), "wwan0"); err != nil || b != (bearer{address: "10.1.2.3/29", mtu: 1500}) {
		t.Error(b, err)
	}
	if _, err := read(ip(3), "wwan0"); err == nil {
		t.Error("DHCP is not supported")
	}
	with := func(p props, address string) props {
		p["Ip6Config"] = dbus.MakeVariant(props{"method": dbus.MakeVariant(uint32(methodStatic)), "address": dbus.MakeVariant(address), "prefix": dbus.MakeVariant(uint32(64)), "gateway": dbus.MakeVariant("fe80::1")})
		return p
	}
	if b, err := read(with(ip(methodStatic), "2001:db8::5"), "wwan0"); err != nil || b.six != (six{"2001:db8::5/64", "fe80::1", false}) {
		t.Error(b, err)
	}
	if b, err := read(with(ip(3), "fe80::5"), "wwan0"); err != nil || b.address != "" || !b.six.ask {
		t.Error("only IPv6", b, err)
	}
	if _, err := read(ip(methodStatic), "wwan1"); err == nil {
		t.Error("another interface")
	}
}

// A card must never lose its last tries to this program.
func TestPin(t *testing.T) {
	m := func(lock, tries uint32) modem {
		return modem{modem: props{"UnlockRequired": dbus.MakeVariant(lock), "UnlockRetries": dbus.MakeVariant(map[uint32]uint32{lockPIN: tries})}}
	}
	for name, x := range map[string]struct {
		m            modem
		pin, refused string
	}{
		"two tries left": {m(lockPIN, 2), "1234", ""}, "refused before": {m(lockPIN, 3), "1234", "1234"},
		"no PIN": {m(lockPIN, 3), "", ""}, "PUK": {m(lockPUK, 0), "1234", ""},
	} {
		// Without a bus, sending would panic.
		if err := unlock(t.Context(), nil, x.m, x.pin, x.refused); err == nil {
			t.Error(name)
		}
	}
}

// A change of the configuration can end a line in the middle of its work. The
// traffic it had taken must not stay there.
func TestCleanUpGoesOn(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\necho \"$@\" >>"+log+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l := &line{m: New(nil), i: api.Interface{Name: "wwan0"}, up: true, taken: true}
	l.drop(ctx)
	got, _ := os.ReadFile(log)
	for _, want := range []string{"route del default dev wwan0 table " + takenTable, "address flush dev wwan0", "link set wwan0 down"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("%s is missing in\n%s", want, got)
		}
	}
}

func TestModemInReserve(t *testing.T) {
	active := false
	m := New(func(string) bool { return false })
	m.Active = func(string) bool { return active }
	c := model.Config{Interfaces: []api.Interface{{Name: "wwan0", Type: api.InterfaceTypeMobile}}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, active = range []bool{false, true, false} {
		m.Follow(ctx, c)
		if s := m.Status(); len(s) != 1 || (s[0].State == "in reserve") == active || (len(m.lines) == 1) != active {
			t.Errorf("active %v: %+v", active, s)
		}
	}
}
