package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// GetRoutingNeighbors asks FRRouting about the routers it talks to.
func (s *Server) GetRoutingNeighbors(ctx context.Context, _ api.GetRoutingNeighborsRequestObject) (api.GetRoutingNeighborsResponseObject, error) {
	c := s.engine.Effective()
	out := api.GetRoutingNeighbors200JSONResponse{}
	if !render.Dynamic(c) {
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return append(out, neighbors(c, func(command string) []byte {
		b, err := exec.CommandContext(ctx, "vtysh", "-c", command).Output()
		if err != nil {
			slog.Warn("asking FRRouting failed", "command", command, "err", err)
			return nil
		}
		return b
	})...), nil
}

// neighbors lists the neighbors of all protocols that are on. show runs a
// command of FRRouting and returns nothing when that fails.
func neighbors(c model.Config, show func(command string) []byte) []api.RoutingNeighbor {
	var bgp, ospf, ospf6, isis, bfd bool
	var out []api.RoutingNeighbor
	vrfOf := model.VrfOf(c)
	tables := model.RoutingTables(c)
	for _, t := range tables {
		bgp = bgp || t.HasBgp()
		ospf = ospf || t.HasOspf()
		ospf6 = ospf6 || t.HasOspf() && model.Bool(t.Ospf.Ipv6)
		isis = isis || t.HasIsis()
		bfd = bfd || t.HasBfd()
	}
	if bgp {
		out = append(out, bgpNeighbors(tables, show("show bgp vrf all neighbors json"))...)
	}
	if ospf {
		out = append(out, ospfNeighbors(show("show ip ospf vrf all neighbor json"))...)
	}
	if ospf6 {
		out = append(out, ospf6Neighbors(show("show ipv6 ospf6 vrf all neighbor json"), vrfOf)...)
	}
	if isis {
		out = append(out, isisNeighbors(show("show isis vrf all neighbor json"), vrfOf)...)
	}
	for _, t := range tables {
		if !t.HasRip() {
			continue
		}
		vrf := ""
		if t.Vrf != "" {
			vrf = "vrf " + t.Vrf + " "
		}
		out = append(out, ripNeighbors(show("show ip rip "+vrf+"status"), api.RoutingNeighborProtocolRip, t.Vrf)...)
		if model.Bool(t.Rip.Ipv6) {
			out = append(out, ripNeighbors(show("show ipv6 ripng "+vrf+"status"), api.RoutingNeighborProtocolRipng, t.Vrf)...)
		}
	}
	if bfd {
		out = append(out, bfdNeighbors(show("show bfd peers json"))...)
	}
	return out
}

// optional returns nil for an empty value.
func optional[T comparable](v T) *T {
	var none T
	if v == none {
		return nil
	}
	return &v
}

// vrfName turns the name FRRouting uses for the main table into ours.
func vrfName(s string) *string {
	if s == "default" {
		return nil
	}
	return optional(s)
}

type bgpPeer struct {
	RemoteAs    int    `json:"remoteAs"`
	Description string `json:"nbrDesc"`
	State       string `json:"bgpState"`
	UpMsec      int    `json:"bgpTimerUpMsec"`
	LastReset   string `json:"lastResetDueTo"`
	Families    map[string]struct {
		Accepted int `json:"acceptedPrefixCounter"`
		Sent     int `json:"sentPrefixCounter"`
	} `json:"addressFamilyInfo"`
}

// bgpNeighbors lists the configured neighbors, also when FRRouting does not
// know them yet.
func bgpNeighbors(tables []model.RoutingIn, b []byte) []api.RoutingNeighbor {
	// A VRF holds its neighbors by address, between other values.
	var vrfs map[string]map[string]json.RawMessage
	if len(b) > 0 {
		if err := json.Unmarshal(b, &vrfs); err != nil {
			slog.Warn("reading BGP neighbors failed", "err", err)
		}
	}
	var out []api.RoutingNeighbor
	for _, t := range tables {
		vrf := t.Vrf
		if vrf == "" {
			vrf = "default"
		}
		if !t.HasBgp() {
			continue
		}
		for _, n := range model.List(t.Bgp.Neighbors) {
			if model.Bool(n.Disabled) {
				continue
			}
			x := api.RoutingNeighbor{
				Protocol: api.RoutingNeighborProtocolBgp, Vrf: vrfName(vrf), Neighbor: n.Address, Address: &n.Address,
				Description: n.Description, As: &n.As, State: "unknown",
			}
			var p bgpPeer
			if raw := vrfs[vrf][model.Canonical(n.Address)]; raw != nil && json.Unmarshal(raw, &p) == nil {
				x.State, x.Up = strings.ToLower(p.State), p.State == "Established"
				if x.Up {
					received, sent := 0, 0
					for _, f := range p.Families {
						received, sent = received+f.Accepted, sent+f.Sent
					}
					x.UptimeSeconds, x.Received, x.Sent = model.Ptr(int64(p.UpMsec/1000)), &received, &sent
				} else {
					x.Error = optional(p.LastReset)
				}
			}
			out = append(out, x)
		}
	}
	return out
}

// each reads JSON values that follow each other. FRRouting writes one per VRF
// for some commands.
func each[T any](b []byte, what string, use func(T)) {
	d := json.NewDecoder(bytes.NewReader(b))
	for d.More() {
		var v T
		if err := d.Decode(&v); err != nil {
			slog.Warn("reading "+what+" failed", "err", err)
			return
		}
		use(v)
	}
}

func ospfNeighbors(b []byte) []api.RoutingNeighbor {
	type neighbor struct {
		State     string `json:"nbrState"`
		UpMsec    int    `json:"upTimeInMsec"`
		Address   string `json:"ifaceAddress"`
		Interface string `json:"ifaceName"`
	}
	type vrf struct {
		Name      string                `json:"vrfName"`
		Neighbors map[string][]neighbor `json:"neighbors"`
	}
	var out []api.RoutingNeighbor
	each(b, "OSPF neighbors", func(vrfs map[string]vrf) {
		for _, name := range slices.Sorted(maps.Keys(vrfs)) {
			v := vrfs[name]
			for _, id := range slices.Sorted(maps.Keys(v.Neighbors)) {
				for _, n := range v.Neighbors[id] {
					iface, _, _ := strings.Cut(n.Interface, ":")
					state, _, _ := strings.Cut(strings.ToLower(n.State), "/")
					out = append(out, api.RoutingNeighbor{
						Protocol: api.RoutingNeighborProtocolOspf, Vrf: vrfName(name), Neighbor: id, Address: optional(n.Address),
						Interface: optional(iface), State: state, Up: ospfUp(n.State), UptimeSeconds: optional(int64(n.UpMsec / 1000)),
					})
				}
			}
		}
	})
	return out
}

// ospfUp judges a state such as Full/DR. Two routers that are neither the
// designated router nor its backup stay at 2-Way, which is fine.
func ospfUp(state string) bool {
	state = strings.ToLower(state)
	return strings.HasPrefix(state, "full") || state == "2-way/drother" || state == "twoway/drother"
}

func ospf6Neighbors(b []byte, vrfOf map[string]string) []api.RoutingNeighbor {
	type list struct {
		Neighbors []struct {
			ID        string `json:"neighborId"`
			State     string `json:"state"`
			Role      string `json:"ifState"`
			Duration  string `json:"duration"`
			Interface string `json:"interfaceName"`
		} `json:"neighbors"`
	}
	var out []api.RoutingNeighbor
	each(b, "OSPFv3 neighbors", func(l list) {
		for _, n := range l.Neighbors {
			out = append(out, api.RoutingNeighbor{
				Protocol: api.RoutingNeighborProtocolOspfv3, Vrf: optional(vrfOf[n.Interface]), Neighbor: n.ID, Interface: optional(n.Interface),
				State: strings.ToLower(n.State), Up: ospfUp(n.State + "/" + n.Role), UptimeSeconds: clock(n.Duration),
			})
		}
	})
	return out
}

func isisNeighbors(b []byte, vrfOf map[string]string) []api.RoutingNeighbor {
	type list struct {
		Areas []struct {
			Circuits []struct {
				Neighbor  string `json:"adj"`
				Interface string `json:"interface"`
				State     string `json:"state"`
			} `json:"circuits"`
		} `json:"areas"`
	}
	var out []api.RoutingNeighbor
	each(b, "IS-IS neighbors", func(l list) {
		for _, a := range l.Areas {
			for _, n := range a.Circuits {
				if n.Neighbor == "" {
					continue
				}
				out = append(out, api.RoutingNeighbor{
					Protocol: api.RoutingNeighborProtocolIsis, Vrf: optional(vrfOf[n.Interface]), Neighbor: n.Neighbor,
					Interface: optional(n.Interface), State: strings.ToLower(n.State), Up: n.State == "Up",
				})
			}
		}
	})
	return out
}

// ripNeighbors reads the table of sources, the only part of the text about
// neighbors. RIP keeps no connection, so a source counts as up while its
// routes are valid.
func ripNeighbors(b []byte, proto api.RoutingNeighborProtocol, vrf string) []api.RoutingNeighbor {
	var out []api.RoutingNeighbor
	_, table, _ := strings.Cut(string(b), "Routing Information Sources:")
	address := ""
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) == 1 {
			address = f[0] // a long IPv6 address has a line of its own
			continue
		}
		if len(f) == 4 && address != "" {
			f = append([]string{address}, f...)
		}
		address = ""
		if len(f) != 5 {
			continue
		}
		if _, err := strconv.Atoi(f[1]); err != nil {
			continue // the heading
		}
		last := clock(f[4])
		x := api.RoutingNeighbor{Protocol: proto, Vrf: optional(vrf), Neighbor: f[0], Address: &f[0], State: "active", Up: true}
		if last != nil && *last > 180 {
			x.State, x.Up, x.Error = "silent", false, model.Ptr(fmt.Sprintf("Last heard %s ago", f[4]))
		}
		out = append(out, x)
	}
	return out
}

func bfdNeighbors(b []byte) []api.RoutingNeighbor {
	type peer struct {
		Address    string `json:"peer"`
		Vrf        string `json:"vrf"`
		Interface  string `json:"interface"`
		Status     string `json:"status"`
		Uptime     int64  `json:"uptime"`
		Diagnostic string `json:"diagnostic"`
	}
	var out []api.RoutingNeighbor
	each(b, "BFD neighbors", func(peers []peer) {
		for _, p := range peers {
			x := api.RoutingNeighbor{
				Protocol: api.RoutingNeighborProtocolBfd, Vrf: vrfName(p.Vrf), Neighbor: p.Address, Address: &p.Address,
				Interface: optional(p.Interface), State: strings.ToLower(p.Status), Up: p.Status == "up",
			}
			if x.Up {
				x.UptimeSeconds = &p.Uptime
			} else if p.Diagnostic != "" && p.Diagnostic != "ok" {
				x.Error = &p.Diagnostic
			}
			out = append(out, x)
		}
	})
	return out
}

// clock reads a duration such as 00:01:05, or 1d02h03m from a day on.
func clock(s string) *int64 {
	var h, m, sec, d, w int64
	if n, _ := fmt.Sscanf(s, "%d:%d:%d", &h, &m, &sec); n == 3 {
		return model.Ptr(h*3600 + m*60 + sec)
	}
	if n, _ := fmt.Sscanf(s, "%dw%dd%dh", &w, &d, &h); n == 3 {
		return model.Ptr(((w*7+d)*24 + h) * 3600)
	}
	if n, _ := fmt.Sscanf(s, "%dd%dh%dm", &d, &h, &m); n == 3 {
		return model.Ptr(((d*24+h)*60 + m) * 60)
	}
	return nil
}
