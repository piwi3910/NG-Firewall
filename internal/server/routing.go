package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
	"github.com/piwi3910/NG-Firewall/internal/sdwan"
)

const maxRoutes = 1000

// ipRoute is a route as the ip program writes it in JSON.
type ipRoute struct {
	Type     string   `json:"type"`
	Dst      string   `json:"dst"`
	Gateway  string   `json:"gateway"`
	Via      *ipVia   `json:"via"`
	Dev      string   `json:"dev"`
	Protocol string   `json:"protocol"`
	Scope    string   `json:"scope"`
	Metric   int      `json:"metric"`
	Table    string   `json:"table"`
	Flags    []string `json:"flags"`
	Nexthops []struct {
		Gateway string   `json:"gateway"`
		Via     *ipVia   `json:"via"`
		Dev     string   `json:"dev"`
		Flags   []string `json:"flags"`
	} `json:"nexthops"`
}

type ipVia struct {
	Host string `json:"host"`
}

// GetRoutes lists the routes the kernel uses, which are the ones that count.
func (s *Server) GetRoutes(ctx context.Context, r api.GetRoutesRequestObject) (api.GetRoutesResponseObject, error) {
	c, _ := s.engine.Running()
	names := render.PathTables(c)
	names[254], names[sdwan.DefaultTable] = "main", "sdwan"
	for _, v := range model.List(c.Vrfs) {
		names[model.VrfTable(v.Name)] = v.Name
	}
	var all []api.RouteStatus
	for _, family := range []string{"-4", "-6"} {
		b, err := exec.CommandContext(ctx, "ip", "-j", "-d", "-N", family, "route", "show", "table", "all").Output()
		if err != nil {
			return nil, fmt.Errorf("reading routes: %w", err)
		}
		routes, err := parseRoutes(b, names, family == "-4")
		if err != nil {
			return nil, err
		}
		all = append(all, routes...)
	}
	out := api.RouteTable{Routes: []api.RouteStatus{}}
	for _, x := range all {
		if t := model.Str(r.Params.Table); t != "" && t != x.Table {
			continue
		}
		if p := model.Str(r.Params.Protocol); p != "" && p != x.Protocol {
			continue
		}
		out.Total++
		if len(out.Routes) < maxRoutes {
			out.Routes = append(out.Routes, x)
		}
	}
	return api.GetRoutes200JSONResponse(out), nil
}

// Numbers the kernel and FRRouting give to the sources of routes.
var routeProtocols = map[string]string{
	"2": "connected", "3": "ppp", "4": "static", "9": "ra", "11": "kernel", "16": "dhcp",
	"186": "bgp", "187": "isis", "188": "ospf", "189": "rip", "190": "ripng", "196": "static", "201": "sdwan",
}

func parseRoutes(b []byte, tables map[int]string, v4 bool) ([]api.RouteStatus, error) {
	var in []ipRoute
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("reading routes: %w", err)
	}
	var out []api.RouteStatus
	for _, x := range in {
		id := 254
		if x.Table != "" {
			id, _ = strconv.Atoi(x.Table)
		}
		table, known := tables[id]
		// Numbers, because of -N: 1 is a route to a network, 2 to the firewall itself.
		if !known || (x.Type != "" && x.Type != "1" && x.Type != "unicast") {
			continue
		}
		dst := x.Dst
		switch {
		case dst == "default" && v4:
			dst = "0.0.0.0/0"
		case dst == "default":
			dst = "::/0"
		case !strings.Contains(dst, "/"):
			if a, err := netip.ParseAddr(dst); err == nil {
				dst = netip.PrefixFrom(a, a.BitLen()).String()
			}
		}
		if strings.HasPrefix(dst, "fe80::") {
			continue // every interface has it
		}
		proto, ok := routeProtocols[x.Protocol]
		if !ok {
			proto = x.Protocol
		}
		r := api.RouteStatus{Table: table, Destination: dst, Protocol: proto, Hops: []api.RouteHop{}}
		if x.Metric != 0 {
			r.Metric = &x.Metric
		}
		hop := func(gw string, via *ipVia, dev string, flags []string) {
			if gw == "" && via != nil {
				gw = via.Host
			}
			h := api.RouteHop{Active: !slices.Contains(flags, "linkdown") && !slices.Contains(flags, "dead")}
			if gw != "" {
				h.Gateway = &gw
			}
			if dev != "" {
				h.Interface = &dev
			}
			r.Hops = append(r.Hops, h)
		}
		if len(x.Nexthops) == 0 {
			hop(x.Gateway, x.Via, x.Dev, x.Flags)
		}
		for _, h := range x.Nexthops {
			hop(h.Gateway, h.Via, h.Dev, h.Flags)
		}
		out = append(out, r)
	}
	return out, nil
}
