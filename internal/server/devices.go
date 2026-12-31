package server

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/identity"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// neighbour is a device that the kernel knows on a connected network.
type neighbour struct {
	Dst    string   `json:"dst"`
	Dev    string   `json:"dev"`
	Lladdr string   `json:"lladdr"`
	State  []string `json:"state"`
}

func neighbours(ctx context.Context) ([]neighbour, error) {
	b, err := exec.CommandContext(ctx, "ip", "-j", "neigh", "show").Output()
	if err != nil {
		return nil, fail(503, "The network does not answer")
	}
	var seen []neighbour
	if len(strings.TrimSpace(string(b))) > 0 {
		if err := json.Unmarshal(b, &seen); err != nil {
			return nil, err
		}
	}
	return seen, nil
}

// hardware maps the addresses of connected devices to their hardware addresses.
func hardware(ctx context.Context) map[string]string {
	out := map[string]string{}
	seen, _ := neighbours(ctx)
	for _, n := range seen {
		if m, err := net.ParseMAC(n.Lladdr); err == nil && !slices.Contains(n.State, "FAILED") {
			out[n.Dst] = m.String()
		}
	}
	return out
}

func (s *Server) GetDevices(ctx context.Context, _ api.GetDevicesRequestObject) (api.GetDevicesResponseObject, error) {
	seen, err := neighbours(ctx)
	if err != nil {
		return nil, err
	}
	leases, err := s.GetLeases(ctx, api.GetLeasesRequestObject{})
	if err != nil {
		return nil, err
	}
	c := s.engine.Effective()
	return api.GetDevices200JSONResponse(devices(c, seen, leases.(api.GetLeases200JSONResponse), s.engine.Identities().All(c))), nil
}

// devices puts together what is known about each device, by hardware address.
func devices(c model.Config, seen []neighbour, leases []api.Lease, known []identity.Known) []api.DeviceStatus {
	var out []*api.DeviceStatus
	byMAC := map[string]*api.DeviceStatus{}
	byAddr := map[string]*api.DeviceStatus{}
	get := func(mac, addr string) *api.DeviceStatus {
		if m, err := net.ParseMAC(mac); err == nil {
			mac = m.String()
		}
		d := byMAC[mac]
		if d == nil && mac == "" {
			d = byAddr[addr]
		}
		if d == nil {
			d = &api.DeviceStatus{Addresses: []string{}}
			out = append(out, d)
			if mac != "" {
				d.Mac = &mac
				byMAC[mac] = d
			}
		}
		if addr != "" && !slices.Contains(d.Addresses, addr) {
			d.Addresses = append(d.Addresses, addr)
			byAddr[addr] = d
		}
		return d
	}
	for _, n := range seen {
		if n.Lladdr == "" || slices.Contains(n.State, "FAILED") || slices.Contains(n.State, "NOARP") {
			continue
		}
		if ip, err := netip.ParseAddr(n.Dst); err != nil || ip.IsMulticast() {
			continue
		}
		get(n.Lladdr, n.Dst).Interface = &n.Dev
	}
	for _, l := range leases {
		d := get(l.Mac, l.Address)
		if l.Hostname != nil {
			d.Hostname = l.Hostname
		}
	}
	for _, k := range known {
		d := get("", k.Addr.String())
		d.User, d.Source = &k.User, &k.Source
	}
	for _, x := range c.Devices {
		for _, m := range model.List(x.Macs) {
			if mac, err := net.ParseMAC(m); err == nil && byMAC[mac.String()] != nil {
				d := byMAC[mac.String()]
				d.Device = &x.Name
				if model.Str(x.User) != "" {
					d.User, d.Source = x.User, model.Ptr("device")
				}
			}
		}
		for _, a := range model.List(x.Addresses) {
			if d := byAddr[a]; d != nil {
				d.Device = &x.Name
			}
		}
	}
	list := []api.DeviceStatus{}
	for _, d := range out {
		list = append(list, *d)
	}
	slices.SortStableFunc(list, func(a, b api.DeviceStatus) int {
		return strings.Compare(model.Str(a.Interface), model.Str(b.Interface))
	})
	return list
}
