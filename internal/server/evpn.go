package server

import (
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const maxEvpnDevices = 1000

// GetEvpnStatus asks FRRouting which sites and devices it knows.
func (s *Server) GetEvpnStatus(ctx context.Context, _ api.GetEvpnStatusRequestObject) (api.GetEvpnStatusResponseObject, error) {
	c := s.engine.Effective()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return api.GetEvpnStatus200JSONResponse(evpnStatus(c, func(command string) []byte {
		b, err := exec.CommandContext(ctx, "vtysh", "-c", command).Output()
		if err != nil {
			slog.Warn("asking FRRouting failed", "command", command, "err", err)
			return nil
		}
		return b
	})), nil
}

type evpnVni struct {
	Vni   int    `json:"vni"`
	Type  string `json:"type"`
	State string `json:"state"`
	// Older versions have the addresses in the first one, newer ones a number.
	Before json.RawMessage `json:"numRemoteVteps"`
	Remote []struct {
		IP netip.Addr `json:"ip"`
	} `json:"remoteVteps"`
}

func (v evpnVni) farEnds() []netip.Addr {
	var l []netip.Addr
	_ = json.Unmarshal(v.Before, &l)
	for _, x := range v.Remote {
		l = append(l, x.IP)
	}
	return l
}

type evpnMac struct {
	Type   string `json:"type"`
	FarEnd string `json:"remoteVtep"`
}

// evpnStatus lists the configured networks, also when FRRouting does not know
// them yet. show runs a command of FRRouting and returns nothing when that fails.
func evpnStatus(c model.Config, show func(command string) []byte) api.EvpnStatus {
	out := api.EvpnStatus{Networks: []api.EvpnNetwork{}, Devices: []api.EvpnDevice{}}
	all := model.EvpnInterfaces(c)
	if len(all) == 0 {
		return out
	}
	read := func(command string, to any) {
		if b := show(command); len(b) > 0 {
			if err := json.Unmarshal(b, to); err != nil {
				slog.Warn("reading EVPN failed", "command", command, "err", err)
			}
		}
	}
	var known []evpnVni
	read("show evpn vni detail json", &known)
	byID := map[int]evpnVni{}
	for _, k := range known {
		byID[k.Vni] = k
	}
	// Both have the entries next to a count.
	var hops, neighbors map[int]map[string]json.RawMessage
	var macs map[int]struct {
		Macs map[string]evpnMac `json:"macs"`
	}
	read("show evpn next-hops vni all json", &hops)
	read("show evpn mac vni all json", &macs)
	read("show evpn arp-cache vni all json", &neighbors)

	bridgeOf := map[string]string{}
	for _, i := range c.Interfaces {
		for _, m := range model.List(i.Members) {
			bridgeOf[m] = i.Name
		}
	}
	vrfOf := model.VrfOf(c)
	for _, i := range all {
		id := model.Int(i.Tunnel.Id)
		k, found := byID[id]
		n := api.EvpnNetwork{Id: id, Interface: i.Name, Type: api.EvpnNetworkTypeRouted, Up: found, FarEnds: []string{}}
		var ends []netip.Addr
		if vrf := model.EvpnRoutes(c, i); vrf != "" {
			n.Vrf, n.Up = &vrf, k.State == "Up"
			for hop := range hops[id] {
				if a, err := netip.ParseAddr(hop); err == nil {
					ends = append(ends, a.Unmap())
				}
			}
		} else {
			n.Type, n.Bridge, n.Vrf = api.EvpnNetworkTypeBridged, optional(bridgeOf[i.Name]), optional(vrfOf[bridgeOf[i.Name]])
			ends = k.farEnds()
			out.Devices = append(out.Devices, evpnDevices(id, macs[id].Macs, neighbors[id])...)
		}
		slices.SortFunc(ends, netip.Addr.Compare)
		for _, a := range slices.Compact(ends) {
			n.FarEnds = append(n.FarEnds, a.String())
		}
		out.Networks = append(out.Networks, n)
	}
	out.TotalDevices = len(out.Devices)
	out.Devices = out.Devices[:min(len(out.Devices), maxEvpnDevices)]
	return out
}

func evpnDevices(id int, macs map[string]evpnMac, neighbors map[string]json.RawMessage) []api.EvpnDevice {
	addrs := map[string][]netip.Addr{}
	for ip, raw := range neighbors {
		var n struct {
			Mac string `json:"mac"`
		}
		if a, err := netip.ParseAddr(ip); err == nil && json.Unmarshal(raw, &n) == nil {
			addrs[n.Mac] = append(addrs[n.Mac], a)
		}
	}
	var out []api.EvpnDevice
	for mac, m := range macs {
		d := api.EvpnDevice{Id: id, Mac: mac, Addresses: []string{}, FarEnd: optional(m.FarEnd)}
		slices.SortFunc(addrs[mac], netip.Addr.Compare)
		for _, a := range addrs[mac] {
			d.Addresses = append(d.Addresses, a.String())
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b api.EvpnDevice) int { return cmp.Compare(a.Mac, b.Mac) })
	return out
}
