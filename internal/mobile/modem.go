package mobile

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Names and numbers of ModemManager, see
// https://www.freedesktop.org/software/ModemManager/api/latest/
const (
	service     = "org.freedesktop.ModemManager1"
	modemIface  = service + ".Modem"
	simpleIface = modemIface + ".Simple"
	gppIface    = modemIface + ".Modem3gpp"
	simIface    = service + ".Sim"
	bearerIface = service + ".Bearer"

	stateFailed    = -1
	stateLocked    = 2
	stateEnabling  = 5
	stateSearching = 7
	stateConnected = 11

	portNet       = 2
	lockPIN       = 2
	lockPUK       = 4
	failedNoSIM   = 2
	ipv4          = 1
	ipv4v6        = 4
	methodDHCP    = 3
	methodStatic  = 2
	enoughRetries = 3
)

type props = map[string]dbus.Variant

// get reads one property. A missing one is the zero value.
func get[T any](p props, name string) T {
	var out T
	if v, ok := p[name]; ok {
		if err := dbus.Store([]any{v.Value()}, &out); err != nil {
			var zero T
			return zero
		}
	}
	return out
}

type port struct {
	Name string
	Kind uint32
}

type quality struct {
	Percent uint32
	Recent  bool
}

// modem is one look at a modem.
type modem struct {
	path  dbus.ObjectPath
	modem props
	gpp   props
}

func (m modem) state() int32 { return get[int32](m.modem, "State") }

func (m modem) has(iface string) bool {
	return slices.Contains(get[[]port](m.modem, "Ports"), port{iface, portNet})
}

func (m modem) describe(s *api.MobileStatus) {
	text := func(v string) *string {
		if v = strings.TrimSpace(v); v == "" {
			return nil
		}
		return &v
	}
	s.Model = text(get[string](m.modem, "Manufacturer") + " " + get[string](m.modem, "Model"))
	if m.state() > stateSearching {
		s.Operator = text(get[string](m.gpp, "OperatorName"))
		s.Technology = text(technology(get[uint32](m.modem, "AccessTechnologies")))
		s.SignalPercent = model.Ptr(int(get[quality](m.modem, "SignalQuality").Percent))
	}
}

func technology(bits uint32) string {
	switch {
	case bits&(1<<15) != 0:
		return "5G"
	case bits&(1<<14) != 0:
		return "4G"
	case bits&(0x1f<<5) != 0:
		return "3G"
	case bits&(0xf<<1) != 0:
		return "2G"
	}
	return ""
}

// find returns the modem behind a network interface.
func find(ctx context.Context, bus *dbus.Conn, iface string) (modem, error) {
	var all map[dbus.ObjectPath]map[string]props
	err := bus.Object(service, "/org/freedesktop/ModemManager1").
		CallWithContext(ctx, "org.freedesktop.DBus.ObjectManager.GetManagedObjects", 0).Store(&all)
	if err != nil {
		return modem{}, fmt.Errorf("the modem service does not answer: %w", err)
	}
	for path, o := range all {
		if m := (modem{path, o[modemIface], o[gppIface]}); m.has(iface) {
			return m, nil
		}
	}
	return modem{}, fmt.Errorf("there is no modem with the interface %s", iface)
}

func properties(ctx context.Context, bus *dbus.Conn, path dbus.ObjectPath, iface string) (props, error) {
	var p props
	err := bus.Object(service, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, iface).Store(&p)
	return p, err
}

// unlock sends the PIN. A wrong one three times locks the card, so it is sent
// only while the card has all its tries, which it has again after a good one.
func unlock(ctx context.Context, bus *dbus.Conn, m modem, pin, refused string) error {
	switch get[uint32](m.modem, "UnlockRequired") {
	case lockPIN:
	case lockPUK:
		return errors.New("the SIM card is blocked and needs its PUK. Put it in a phone to unlock it")
	default:
		return errors.New("the modem or its SIM card is locked")
	}
	if pin == "" {
		return errors.New("the SIM card needs its PIN")
	}
	left, known := get[map[uint32]uint32](m.modem, "UnlockRetries")[lockPIN]
	if pin == refused || known && left < enoughRetries {
		return errors.New("the PIN was wrong. To protect the SIM card it is not tried again. Enter the right one, or unlock the card in a phone")
	}
	return bus.Object(service, get[dbus.ObjectPath](m.modem, "Sim")).CallWithContext(ctx, simIface+".SendPin", 0, pin).Err
}

// bearer is a data connection of a modem.
type bearer struct {
	address string // with prefix length
	mtu     uint32
	six     six
}

// six is the IPv6 side of a data connection, which can be missing.
type six struct {
	address string // with prefix length
	gateway string
	ask     bool // the network announces the rest of the address
}

// connected returns the data connection that already exists with these
// settings, after a restart of this program.
func connected(ctx context.Context, bus *dbus.Conn, m modem, i api.Interface) (bearer, bool) {
	for _, path := range get[[]dbus.ObjectPath](m.modem, "Bearers") {
		p, err := properties(ctx, bus, path, bearerIface)
		if err != nil || !get[bool](p, "Connected") {
			continue
		}
		set := get[props](p, "Properties")
		if get[string](set, "apn") != model.Str(model.Mobile(i).Apn) || get[string](set, "user") != model.Str(i.Username) {
			continue
		}
		if b, err := read(p, i.Name); err == nil {
			return b, true
		}
	}
	return bearer{}, false
}

func read(p props, iface string) (bearer, error) {
	if n := get[string](p, "Interface"); n != iface {
		return bearer{}, fmt.Errorf("the modem uses the interface %s for its data", n)
	}
	ip := get[props](p, "Ip4Config")
	b := bearer{mtu: get[uint32](ip, "mtu"), six: readSix(get[props](p, "Ip6Config"))}
	if get[uint32](ip, "method") == methodStatic && get[string](ip, "address") != "" {
		b.address = fmt.Sprintf("%s/%d", get[string](ip, "address"), get[uint32](ip, "prefix"))
	} else if b.six == (six{}) {
		return b, errors.New("this modem hands out its address in a way that is not supported")
	}
	return b, nil
}

func readSix(p props) six {
	a, err := netip.ParseAddr(get[string](p, "address"))
	method := get[uint32](p, "method")
	if err != nil || !a.Is6() || method != methodStatic && method != methodDHCP {
		return six{}
	}
	s := six{ask: method == methodDHCP || a.IsLinkLocalUnicast()}
	bits := int(get[uint32](p, "prefix"))
	if bits < 1 || bits > 128 {
		bits = 64
	}
	s.address = netip.PrefixFrom(a, bits).String()
	if g, err := netip.ParseAddr(get[string](p, "gateway")); err == nil && g.Is6() {
		s.gateway = g.String()
	}
	return s
}

func connect(ctx context.Context, bus *dbus.Conn, m modem, i api.Interface) (bearer, error) {
	set := model.Mobile(i)
	args := props{"allow-roaming": dbus.MakeVariant(model.Bool(set.Roaming))}
	for k, v := range map[string]string{"apn": model.Str(set.Apn), "user": model.Str(i.Username), "password": model.Str(i.Password)} {
		if v != "" {
			args[k] = dbus.MakeVariant(v)
		}
	}
	var path dbus.ObjectPath
	var err error
	// Not every modem and network can do both.
	for _, kind := range []uint32{ipv4v6, ipv4} {
		args["ip-type"] = dbus.MakeVariant(kind)
		if err = bus.Object(service, m.path).CallWithContext(ctx, simpleIface+".Connect", 0, args).Store(&path); err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return bearer{}, fmt.Errorf("connecting failed: %w", err)
	}
	p, err := properties(ctx, bus, path, bearerIface)
	if err != nil {
		return bearer{}, err
	}
	return read(p, i.Name)
}

// disconnect ends all data connections of the modem.
func disconnect(ctx context.Context, bus *dbus.Conn, path dbus.ObjectPath) error {
	return bus.Object(service, path).CallWithContext(ctx, simpleIface+".Disconnect", 0, dbus.ObjectPath("/")).Err
}
