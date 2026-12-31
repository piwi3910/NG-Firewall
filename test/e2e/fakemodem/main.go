// Command fakemodem stands in for ModemManager in tests. It has one modem with
// a locked SIM card, and an interface that exists already. It prints what it
// is asked to do.
package main

import (
	"flag"
	"fmt"
	"log"
	"sync"

	"github.com/godbus/dbus/v5"
)

const (
	mm    = "org.freedesktop.ModemManager1"
	modem = dbus.ObjectPath("/org/freedesktop/ModemManager1/Modem/0")
	sim   = dbus.ObjectPath("/org/freedesktop/ModemManager1/SIM/0")
	data  = dbus.ObjectPath("/org/freedesktop/ModemManager1/Bearer/0")
)

type props = map[string]dbus.Variant

type port struct {
	Name string
	Kind uint32
}

type quality struct {
	Percent uint32
	Recent  bool
}

type fake struct {
	iface, address, six, gateway, pin string

	mu        sync.Mutex
	locked    bool
	tries     uint32
	connected bool
	settings  props
}

func (f *fake) modem() props {
	state, lock, bearers := int32(8), uint32(1), []dbus.ObjectPath{}
	if f.locked {
		state, lock = 2, 2
	} else if f.connected {
		state, bearers = 11, append(bearers, data)
	}
	return props{
		"State": dbus.MakeVariant(state), "UnlockRequired": dbus.MakeVariant(lock),
		"UnlockRetries": dbus.MakeVariant(map[uint32]uint32{2: f.tries}),
		"Ports":         dbus.MakeVariant([]port{{"cdc-wdm0", 6}, {f.iface, 2}}),
		"Manufacturer":  dbus.MakeVariant("Test"), "Model": dbus.MakeVariant("Modem 5"),
		"AccessTechnologies": dbus.MakeVariant(uint32(1 << 14)), "SignalQuality": dbus.MakeVariant(quality{71, true}),
		"Sim": dbus.MakeVariant(sim), "Bearers": dbus.MakeVariant(bearers),
	}
}

func (f *fake) GetManagedObjects() (map[dbus.ObjectPath]map[string]props, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return map[dbus.ObjectPath]map[string]props{modem: {
		mm + ".Modem": f.modem(), mm + ".Modem.Modem3gpp": {"OperatorName": dbus.MakeVariant("Test Mobile")}}}, nil
}

func (f *fake) GetAll(string) (props, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return props{"Interface": dbus.MakeVariant(f.iface), "Connected": dbus.MakeVariant(f.connected), "Properties": dbus.MakeVariant(f.settings),
		"Ip4Config": dbus.MakeVariant(props{"method": dbus.MakeVariant(uint32(2)), "address": dbus.MakeVariant(f.address),
			"prefix": dbus.MakeVariant(uint32(24)), "mtu": dbus.MakeVariant(uint32(1430))}),
		"Ip6Config": dbus.MakeVariant(props{"method": dbus.MakeVariant(uint32(2)), "address": dbus.MakeVariant(f.six), "gateway": dbus.MakeVariant(f.gateway), "prefix": dbus.MakeVariant(uint32(64))})}, nil
}

func (f *fake) SendPin(pin string) *dbus.Error {
	f.mu.Lock()
	defer f.mu.Unlock()
	fmt.Println("pin", pin)
	if pin != f.pin {
		f.tries--
		return dbus.NewError(mm+".Error.MobileEquipment.IncorrectPassword", []any{"Incorrect password"})
	}
	f.locked, f.tries = false, 3
	return nil
}

func (f *fake) Connect(s props) (dbus.ObjectPath, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s["ip-type"].Value() != uint32(4) {
		return "/", dbus.NewError(mm+".Error.Core.Failed", []any{"IPv4 only"})
	}
	fmt.Println("connect", s["apn"].Value(), s["allow-roaming"].Value())
	f.connected, f.settings = true, s
	return data, nil
}

func (f *fake) Disconnect(dbus.ObjectPath) *dbus.Error {
	f.mu.Lock()
	defer f.mu.Unlock()
	fmt.Println("disconnect")
	f.connected = false
	return nil
}

func main() {
	f := &fake{locked: true, tries: 3}
	flag.StringVar(&f.iface, "interface", "wwan0", "network interface of the modem")
	flag.StringVar(&f.address, "address", "100.64.9.2", "address the network gives")
	flag.StringVar(&f.six, "six", "fe80::9:2", "IPv6 address, which the network completes")
	flag.StringVar(&f.gateway, "gateway", "fe80::9:1", "IPv6 gateway")
	flag.StringVar(&f.pin, "pin", "1234", "PIN of the SIM card")
	flag.Parse()
	bus, err := dbus.ConnectSystemBus()
	if err != nil {
		log.Fatal(err)
	}
	for _, e := range []struct {
		path  dbus.ObjectPath
		iface string
	}{
		{"/org/freedesktop/ModemManager1", "org.freedesktop.DBus.ObjectManager"},
		{modem, mm + ".Modem.Simple"}, {sim, mm + ".Sim"}, {data, "org.freedesktop.DBus.Properties"},
	} {
		if err := bus.Export(f, e.path, e.iface); err != nil {
			log.Fatal(err)
		}
	}
	if _, err := bus.RequestName(mm, 0); err != nil {
		log.Fatal(err)
	}
	fmt.Println("ready")
	select {}
}
