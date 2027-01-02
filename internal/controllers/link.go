// Package controllers works with the controllers of switches and access points,
// and with switches that have an API of their own.
package controllers

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Equipment is a switch or access point.
type Equipment struct {
	MAC, Name, Model, Address, Version string
	Kind                               api.ControllerEquipmentKind
	Up                                 bool
	Above, AbovePort                   string // what it is connected to
	Port                               string // its own port there
	Wireless                           bool   // connected to that over the air
	Ports                              []Port
	CanRestart                         bool
	id                                 string // what the maker calls it, if that is not the hardware address
}

// Port is a port of a switch.
type Port struct {
	ID, Name string
	Up       bool
	VLAN     int // of devices that send no number. 0 is the network without one
	Uplink   bool
	// Leads is set if it is known that other equipment or the firewall is there.
	Leads     bool
	CanSwitch bool // on and off, which Enabled tells
	Enabled   bool
	NoVLAN    bool // it is not known
	index     string
}

// Interface is what can be turned on and off. Those of ports and wireless
// networks follow from these.
type Interface struct {
	ID, Name  string
	Kind      api.ControllerInterfaceKind
	Equipment string // the hardware address
	Port      string // the ID of the port there
	Wifi      string // the ID of the wireless network
	Enabled   bool
	Up        *bool
	Locked    string // why it must stay on
}

// Client is a device that is connected to equipment.
type Client struct {
	MAC, Name, Address    string
	Equipment, Port, Wifi string // the hardware address, the port there and the name of the network
	Blocked               bool
}

// Neighbour is what equipment sees at the other end of a port, as LLDP and
// similar protocols tell.
type Neighbour struct {
	Equipment, Port    string // the hardware address, and the port there
	MAC, Name, FarPort string // of the other end
	Model              string
	Kind               api.ControllerEquipmentKind // empty if it is not known
}

// Network is a network that the equipment knows. VLAN 0 has no number.
type Network struct {
	ID, Name string
	VLAN     int
}

// Wifi is a wireless network.
type Wifi struct {
	ID, Name string
	VLAN     int
	Fixed    bool // the VLAN cannot be changed
	Enabled  bool
}

// Facts is what a controller tells.
type Facts struct {
	Product, Version string
	Equipment        []Equipment
	Clients          []Client
	Neighbours       []Neighbour
	Networks         []Network
	Wifi             []Wifi
	Interfaces       []Interface
	// Carried has lists of VLANs, such as 1,10-20 or all, that ports let
	// through without knowing them as networks.
	Carried []string
}

// Wanted is a network of the firewall.
type Wanted struct {
	Name    string
	VLAN    int
	Address netip.Prefix // of the firewall there. Not valid without IPv4
	DHCP    bool         // the firewall gives out the addresses
}

// Want is what the firewall needs.
type Want struct {
	Networks []Wanted
	// DNS and Time are the address of the firewall, if the network with the
	// controller may use these services.
	DNS, Time string
	Timezone  string
	MACs      []string // of the firewall
}

// Finding is a setting that does not fit the firewall.
type Finding struct {
	ID, Title, Now, Wanted, Why, Risk string
	// Careful is set for a change that is not proposed by default.
	Careful bool
	// Fix changes it. Nil if that takes a person.
	Fix func(context.Context) error
}

// ErrUnsupported is for what a maker's API does not offer.
var ErrUnsupported = errors.New("this controller does not offer that")

// Link speaks the language of one maker. To support another one, write a Link
// and add it to makers.
type Link interface {
	// Facts reads what there is.
	Facts(ctx context.Context) (Facts, error)
	// Check compares the settings with what the firewall needs. It only reads.
	Check(ctx context.Context, f Facts, w Want) ([]Finding, error)
	// AddNetwork creates a VLAN that does not exist yet.
	AddNetwork(ctx context.Context, f Facts, w Want, n Wanted) error
	// SetPort chooses the network of the devices at a port.
	SetPort(ctx context.Context, f Facts, equipment, port string, vlan int) error
	// SetWifi chooses the network of the devices on a wireless network.
	SetWifi(ctx context.Context, f Facts, id string, vlan int) error
	// Block keeps a device off the network, or lets it back.
	Block(ctx context.Context, mac string, on bool) error
	// Switch turns an interface on or off.
	Switch(ctx context.Context, f Facts, i Interface, on bool) error
	// Restart restarts a device. It returns when that has begun.
	Restart(ctx context.Context, e Equipment) error
	Close()
}

var makers = map[api.ControllerType]func(context.Context, *caller, api.Controller) (Link, error){
	api.ControllerTypeUnifi:    openUnifi,
	api.ControllerTypeOmada:    openOmada,
	api.ControllerTypeMikrotik: openMikrotik,
	api.ControllerTypeOpenwrt:  openOpenwrt,
	api.ControllerTypeSonic:    openSonic,
	api.ControllerTypeSnmp:     openSnmp,
	api.ControllerTypeMeraki:   openMeraki,
	api.ControllerTypeNebula:   openNebula,
	api.ControllerTypeAruba:    openAruba,
	api.ControllerTypeRuckus:   openRuckus,
}

// Open signs in to a controller.
func Open(ctx context.Context, c api.Controller) (Link, error) {
	open := makers[c.Type]
	if open == nil {
		return nil, fmt.Errorf("%q is not a kind of controller", c.Type)
	}
	call, err := newCaller(c)
	if err != nil {
		return nil, err
	}
	l, err := open(ctx, call, c)
	if err != nil {
		call.close()
	}
	return l, err
}

func mac(s string) string {
	if m, err := net.ParseMAC(s); err == nil {
		return m.String()
	}
	return ""
}

func (f Facts) network(vlan int) *Network {
	if i := slices.IndexFunc(f.Networks, func(n Network) bool { return n.VLAN == vlan }); i >= 0 {
		return &f.Networks[i]
	}
	return nil
}

// at finds a port.
func (f Facts) at(equipment, id string) (*Equipment, *Port, error) {
	for i := range f.Equipment {
		e := &f.Equipment[i]
		if e.MAC != equipment && e.MAC != mac(equipment) {
			continue
		}
		for j := range e.Ports {
			if p := &e.Ports[j]; p.ID == id {
				return e, p, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("there is no port %s on %s", id, equipment)
}

// port finds a port that may get another VLAN.
func (f Facts) port(equipment, id string) (*Equipment, *Port, error) {
	e, p, err := f.at(equipment, id)
	if err == nil && p.Uplink {
		return nil, nil, fmt.Errorf("port %s of %s leads to other equipment, so changing it could cut off a part of the network", id, e.Name)
	}
	return e, p, err
}

func vlanName(n int) string {
	if n == 0 {
		return "the network without a number"
	}
	return fmt.Sprintf("VLAN %d", n)
}

// missing finds the VLANs of the firewall that the equipment does not know.
func missing(l Link, f Facts, w Want) []Finding {
	var out []Finding
	for _, n := range w.Networks {
		if n.VLAN == 0 || f.network(n.VLAN) != nil {
			continue
		}
		out = append(out, Finding{
			ID: fmt.Sprintf("vlan-%d", n.VLAN), Title: fmt.Sprintf("VLAN %d (%s) is missing", n.VLAN, n.Name),
			Now: "Not known there", Wanted: fmt.Sprintf("A network %s with VLAN %d, with addresses from this firewall", n.Name, n.VLAN),
			Why: "Switch ports and Wi-Fi networks can only use a VLAN that the switches know",
			Fix: func(ctx context.Context) error { return l.AddNetwork(ctx, f, w, n) },
		})
	}
	return out
}

var moment = time.Second

// pause waits a moment. It returns false when there is no time left.
func pause(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(moment):
		return true
	}
}

func or(s, empty string) string {
	if strings.TrimSpace(s) == "" {
		return empty
	}
	return s
}
