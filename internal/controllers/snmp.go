package controllers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// snmp reads any switch that knows the usual tables. It only turns ports on and
// off: what else switches accept through SNMP differs too much from maker to maker.
type snmp struct{ *gosnmp.GoSNMP }

const (
	oidDescription = ".1.3.6.1.2.1.1.1.0"
	oidName        = ".1.3.6.1.2.1.1.5.0"
	oidBridge      = ".1.3.6.1.2.1.17.1.1.0"       // its hardware address
	oidPortIndex   = ".1.3.6.1.2.1.17.1.4.1.2"     // interface of each port of the bridge
	oidHosts       = ".1.3.6.1.2.1.17.4.3.1.2"     // port of each hardware address
	oidVlanHosts   = ".1.3.6.1.2.1.17.7.1.2.2.1.2" // the same, for each VLAN
	oidVlanName    = ".1.3.6.1.2.1.17.7.1.4.3.1.1"
	oidPortVlan    = ".1.3.6.1.2.1.17.7.1.4.5.1.1"
	oidIfOn        = ".1.3.6.1.2.1.2.2.1.7" // 1 is on, 2 is off
	oidIfUp        = ".1.3.6.1.2.1.2.2.1.8"
	oidIfName      = ".1.3.6.1.2.1.31.1.1.1.1"
	oidIfAlias     = ".1.3.6.1.2.1.31.1.1.1.18"
	oidLldp        = ".1.0.8802.1.1.2.1.3"
	oidLldpPortID  = ".1.0.8802.1.1.2.1.3.7.1.3" // of its own ports
	oidLldpPort    = ".1.0.8802.1.1.2.1.3.7.1.4"
	oidNear        = ".1.0.8802.1.1.2.1.4.1.1" // what it sees: a column, then time, port and number
)

func openSnmp(ctx context.Context, _ *caller, c api.Controller) (Link, error) {
	host, port, _ := model.ControllerAddress(c)
	n, _ := strconv.ParseUint(port, 10, 16)
	fresh := func() *gosnmp.GoSNMP {
		return &gosnmp.GoSNMP{Context: ctx, Target: host, Port: uint16(n), Transport: "udp", Timeout: 3 * time.Second, Retries: 1, MaxOids: 20, MaxRepetitions: 20}
	}
	var tries []*gosnmp.GoSNMP
	if user := model.Str(c.Username); user != "" {
		for _, auth := range []gosnmp.SnmpV3AuthProtocol{gosnmp.SHA256, gosnmp.SHA} {
			g := fresh()
			g.Version, g.SecurityModel, g.MsgFlags = gosnmp.Version3, gosnmp.UserSecurityModel, gosnmp.AuthPriv
			g.SecurityParameters = &gosnmp.UsmSecurityParameters{UserName: user, AuthenticationProtocol: auth, PrivacyProtocol: gosnmp.AES,
				AuthenticationPassphrase: model.Str(c.Password), PrivacyPassphrase: model.Str(c.Password)}
			tries = append(tries, g)
		}
	} else {
		g := fresh()
		g.Version, g.Community = gosnmp.Version2c, model.Str(c.Key)
		tries = append(tries, g)
	}
	var last error
	for _, g := range tries {
		if err := g.Connect(); err != nil {
			return nil, fmt.Errorf("cannot reach the switch: %w", err)
		}
		_, err := g.Get([]string{oidDescription})
		if err == nil {
			return &snmp{g}, nil
		}
		_ = g.Conn.Close()
		if last = err; ctx.Err() != nil {
			break
		}
	}
	if model.Str(c.Username) == "" {
		return nil, errors.New("the switch does not answer. SNMP may be off there, or the community is wrong: a switch then says nothing")
	}
	if ne := net.Error(nil); errors.As(last, &ne) || strings.Contains(last.Error(), "timeout") {
		return nil, errors.New("the switch does not answer. Check that SNMP version 3 is on there")
	}
	return nil, fmt.Errorf("the switch refused the user. It needs SNMP version 3 with SHA and AES, and one password for both: %w", last)
}

func (s *snmp) Close() { _ = s.Conn.Close() }

// table reads a table. The keys are what follows the number of the table.
func (s *snmp) table(ctx context.Context, oid string) (map[string]gosnmp.SnmpPDU, error) {
	s.Context = ctx
	out := map[string]gosnmp.SnmpPDU{}
	err := s.BulkWalk(oid, func(p gosnmp.SnmpPDU) error {
		if k, ok := strings.CutPrefix(p.Name, oid+"."); ok {
			out[k] = p
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("the switch stopped answering: %w", err)
	}
	return out, nil
}

func words(p gosnmp.SnmpPDU) string {
	b, _ := p.Value.([]byte)
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
}

func whole(p gosnmp.SnmpPDU) int { return int(gosnmp.ToBigInt(p.Value).Int64()) }

// hostOf reads the hardware address at the end of a key.
func hostOf(key string) string {
	parts := strings.Split(key, ".")
	if len(parts) < 6 {
		return ""
	}
	a := make(net.HardwareAddr, 6)
	for i, p := range parts[len(parts)-6:] {
		n, err := strconv.ParseUint(p, 10, 8)
		if err != nil {
			return ""
		}
		a[i] = byte(n)
	}
	return a.String()
}

func (s *snmp) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "SNMP", Networks: []Network{{Name: "untagged"}}}
	s.Context = ctx
	about, err := s.Get([]string{oidDescription, oidName, oidBridge})
	if err != nil {
		return f, fmt.Errorf("the switch does not answer: %w", err)
	}
	e := Equipment{Kind: api.ControllerEquipmentKindSwitch, Address: s.Target, Up: true}
	for _, p := range about.Variables {
		switch p.Name {
		case oidDescription:
			e.Model, _, _ = strings.Cut(words(p), "\n")
			if r := []rune(strings.TrimSpace(e.Model)); len(r) > 80 {
				e.Model = string(r[:80]) + "…"
			}
		case oidName:
			e.Name = words(p)
		case oidBridge:
			if b, _ := p.Value.([]byte); len(b) == 6 {
				e.MAC = net.HardwareAddr(b).String()
			}
		}
	}
	e.Name = or(e.Name, s.Target)
	if e.MAC == "" || e.MAC == "00:00:00:00:00:00" {
		return f, errors.New("this device answers, but does not tell which devices are at its ports. The table for that is BRIDGE-MIB")
	}
	tables := map[string]map[string]gosnmp.SnmpPDU{}
	for _, oid := range []string{oidPortIndex, oidVlanHosts, oidVlanName, oidPortVlan, oidIfOn, oidIfUp, oidIfName, oidIfAlias} {
		if tables[oid], err = s.table(ctx, oid); err != nil {
			return f, err
		}
	}
	hosts := tables[oidVlanHosts]
	if len(hosts) == 0 {
		if hosts, err = s.table(ctx, oidHosts); err != nil {
			return f, err
		}
	}
	ports := slices.SortedFunc(maps.Keys(tables[oidPortIndex]), func(a, b string) int {
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return x - y
	})
	names := map[int]string{}
	for _, k := range ports {
		index := strconv.Itoa(whole(tables[oidPortIndex][k]))
		p := Port{ID: or(words(tables[oidIfName][index]), k), Name: words(tables[oidIfAlias][index]), index: index}
		if on, ok := tables[oidIfOn][index]; ok {
			p.CanSwitch, p.Enabled = true, whole(on) != 2
		}
		if up, ok := tables[oidIfUp][index]; ok {
			p.Up = whole(up) == 1
		}
		if v, ok := tables[oidPortVlan][k]; ok && whole(v) > 1 {
			p.VLAN = whole(v)
		}
		n, _ := strconv.Atoi(k)
		names[n] = p.ID
		e.Ports = append(e.Ports, p)
	}
	for _, k := range slices.Sorted(maps.Keys(tables[oidVlanName])) {
		if n, _ := strconv.Atoi(k); n > 1 {
			f.Networks = append(f.Networks, Network{ID: k, Name: or(words(tables[oidVlanName][k]), "VLAN "+k), VLAN: n})
		}
	}
	seen := map[string]bool{e.MAC: true}
	for _, k := range slices.Sorted(maps.Keys(hosts)) {
		// Port 0 is one that the switch does not know, or its own address.
		a, port := hostOf(k), names[whole(hosts[k])]
		if a != "" && port != "" && !seen[a] {
			seen[a] = true
			f.Clients = append(f.Clients, Client{MAC: a, Equipment: e.MAC, Port: port})
		}
	}
	f.Equipment = []Equipment{e}
	f.Neighbours, err = s.neighbours(ctx, e)
	return f, err
}

// neighbours reads what the switch sees through LLDP.
func (s *snmp) neighbours(ctx context.Context, e Equipment) ([]Neighbour, error) {
	near, err := s.table(ctx, oidNear)
	if err != nil || len(near) == 0 {
		return nil, err
	}
	ids, err := s.table(ctx, oidLldpPortID)
	if err != nil {
		return nil, err
	}
	about, err := s.table(ctx, oidLldpPort)
	if err != nil {
		return nil, err
	}
	// LLDP counts the ports by itself. What they are called leads to ours.
	port := func(n string) string {
		for _, name := range []string{words(ids[n]), words(about[n])} {
			if i := slices.IndexFunc(e.Ports, func(p Port) bool { return name != "" && (p.ID == name || p.Name == name) }); i >= 0 {
				return e.Ports[i].ID
			}
		}
		if i := slices.IndexFunc(e.Ports, func(p Port) bool { return p.ID == n }); i >= 0 {
			return n
		}
		return cmp.Or(words(ids[n]), n)
	}
	var out []Neighbour
	for _, k := range slices.Sorted(maps.Keys(near)) {
		rest, ok := strings.CutPrefix(k, "5.") // the column with what it calls itself
		if !ok {
			continue
		}
		at := strings.Split(rest, ".")
		if len(at) != 3 {
			continue
		}
		x := Neighbour{Equipment: e.MAC, Port: port(at[1]), Name: words(near["9."+rest]), FarPort: words(near["7."+rest])}
		if b, _ := near[k].Value.([]byte); near["4."+rest].Value != nil && whole(near["4."+rest]) == 4 && len(b) == 6 {
			x.MAC = net.HardwareAddr(b).String()
		}
		// A port can be a hardware address too, which tells people little.
		if p, ok := near["6."+rest]; ok && whole(p) == 3 {
			x.FarPort = words(near["8."+rest])
		}
		if b, _ := near["12."+rest].Value.([]byte); len(b) > 0 {
			var can []string
			for i, name := range []string{"other", "repeater", "bridge", "wlan", "router", "telephone", "docsis", "station"} {
				if b[0]&(0x80>>i) != 0 {
					can = append(can, name)
				}
			}
			x.Kind = kindOf(strings.Join(can, " "))
		}
		out = append(out, x)
	}
	return out, nil
}

func (s *snmp) Check(ctx context.Context, f Facts, w Want) ([]Finding, error) {
	// A switch without names of VLANs may still have some.
	out := byHand(w)
	if len(f.Networks) > 1 {
		out = missing(s, f, w)
		for i := range out {
			out[i].Fix = nil
			out[i].Wanted = "Create it in the settings of the switch, and let the port to this firewall carry it"
		}
	}
	lldp, err := s.table(ctx, oidLldp)
	if err != nil {
		return nil, err
	}
	if len(lldp) == 0 {
		out = append(out, Finding{ID: "lldp", Title: "LLDP", Now: "The switch tells nothing about it", Wanted: "Turn it on in the settings of the switch, if it has it",
			Why: "The firewall then sees at which port the switch is, and the map shows it"})
	}
	return out, nil
}

func (s *snmp) AddNetwork(context.Context, Facts, Want, Wanted) error { return ErrUnsupported }

func (s *snmp) SetPort(context.Context, Facts, string, string, int) error { return ErrUnsupported }

func (s *snmp) SetWifi(context.Context, Facts, string, int) error { return ErrUnsupported }

func (s *snmp) Block(context.Context, string, bool) error { return ErrUnsupported }

func (s *snmp) Switch(ctx context.Context, f Facts, i Interface, on bool) error {
	_, p, err := f.at(i.Equipment, i.Port)
	if err != nil {
		return err
	}
	s.Context = ctx
	const refusedByUser = "the switch does not let this user or community change anything. Give it the right to write there"
	out, err := s.Set([]gosnmp.SnmpPDU{{Name: oidIfOn + "." + p.index, Type: gosnmp.Integer, Value: map[bool]int{true: 1, false: 2}[on]}})
	if err != nil {
		// A switch often says nothing to a community that may only read.
		return fmt.Errorf("the switch did not take the change. The user or community may need the right to write there: %w", err)
	}
	switch out.Error {
	case gosnmp.NoError:
		return nil
	case gosnmp.NoAccess, gosnmp.AuthorizationError, gosnmp.NotWritable, gosnmp.ReadOnly, gosnmp.NoSuchName:
		return errors.New(refusedByUser)
	}
	return fmt.Errorf("the switch refused the change: %s", out.Error)
}

func (s *snmp) Restart(context.Context, Equipment) error { return ErrUnsupported }
