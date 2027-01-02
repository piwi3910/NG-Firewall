package server

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/search"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

// mostFlows is how many entries an answer has. More are of no use on a screen.
const mostFlows = 500

// GetFlows tells which device uses which app and where that goes, with speeds.
func (s *Server) GetFlows(ctx context.Context, r api.GetFlowsRequestObject) (api.GetFlowsResponseObject, error) {
	values, err := between("values", r.Params.Values, 0, 200, 0)
	if err != nil {
		return nil, err
	}
	sort := model.Str(r.Params.Sort)
	if f, _ := search.Order(sort); sort != "" && flowFields[f] == nil {
		return nil, fail(http.StatusBadRequest, "Flows cannot be sorted by %q", sort)
	}
	c := s.engine.Effective()
	d := s.look(ctx, c)
	d.inside = searched(c)
	self := ownAddresses()
	streams := s.network.devices.Streams(d.inside, func(netip.Addr) bool { return true })
	l := joinFlows(streams, func(x diag.Stream) (parties, traffic.Ownership) {
		o := s.Traffic.About(traffic.Conn{Protocol: x.Protocol, Source: x.Source.String(), Dest: x.Dest.String(), SrcPort: x.SrcPort, DstPort: x.DstPort})
		source, target := x.Source.Unmap(), x.Target.Unmap()
		// The firewall has private addresses too, which are no devices.
		if self[source] || source.IsLoopback() {
			return parties{direction: firewall}, o
		}
		p := s.Reports.parties(d, source, target, o.Host)
		if self[target] && p.device != "" {
			p.direction = firewall
		}
		return p, o
	}, d.zones, located(c))
	return api.GetFlows200JSONResponse(pickFlows(l, model.Str(r.Params.Search), sort, values)), nil
}

// joinFlows makes one entry of the connections with the same device, app,
// destination and policy. who says whose a connection is.
func joinFlows(streams []diag.Stream, who func(diag.Stream) (parties, traffic.Ownership), zones map[string]string, at func(string) (string, string)) api.FlowList {
	type key struct {
		device     netip.Addr
		app, place string
		protocol   string
		port       int
		policy     string
		in, out    string
	}
	joined := map[key]*api.Flow{}
	busiest := map[key]int64{}
	l := api.FlowList{Flows: []api.Flow{}}
	seen := map[string]bool{}
	for _, x := range streams {
		p, o := who(x)
		if p.device == "" {
			continue
		}
		seen[p.device] = true
		l.Connections++
		device, peer := x.Source.Unmap(), p.peer
		send, receive, sent, received, in, out := x.Sent, x.Received, x.SentBytes, x.ReceivedBytes, o.In, o.Out
		if p.backwards {
			device = x.Target.Unmap()
			send, receive, sent, received, in, out = receive, send, received, sent, out, in
		}
		if p.direction == outward || p.direction == inward {
			l.SendBitsPerSecond += send
			l.ReceiveBitsPerSecond += receive
		}
		k := key{device, o.App, cmp.Or(p.site, p.host, peer.String()), x.Protocol, x.DstPort, o.Policy, in, out}
		f := joined[k]
		if f == nil {
			f = &api.Flow{Device: device.String(), Direction: api.FlowDirection(p.direction), Protocol: x.Protocol}
			joined[k] = f
			set := func(to **string, v string) {
				if v != "" {
					*to = &v
				}
			}
			if x.DstPort != 0 {
				f.Port = &x.DstPort
			}
			_, near := at(f.Device)
			set(&f.DeviceName, p.name)
			set(&f.User, p.user)
			set(&f.App, o.App)
			set(&f.Policy, o.Policy)
			set(&f.From, cmp.Or(zones[in], near))
			if p.direction == firewall {
				set(&f.To, firewall)
			} else {
				set(&f.To, zones[out])
			}
		}
		// Several servers of one site show as the busiest.
		if now := send + receive; f.Connections == 0 || now > busiest[k] {
			busiest[k] = now
			f.Peer, f.Host, f.Country = peer.String(), nil, nil
			if p.host != "" && p.host != f.Peer {
				f.Host = &p.host
			}
			if p.country != "" {
				f.Country = &p.country
			}
		}
		f.Connections++
		f.SendBitsPerSecond += send
		f.ReceiveBitsPerSecond += receive
		f.SentBytes += sent
		f.ReceivedBytes += received
	}
	for _, f := range joined {
		l.Flows = append(l.Flows, *f)
	}
	l.Devices, l.Total = len(seen), len(l.Flows)
	return l
}

// flowFields are what a search can ask for. The first value is the one that
// sorts and that filters offer.
var flowFields = map[string]func(api.Flow) []string{
	"device": func(f api.Flow) []string { return []string{cmp.Or(model.Str(f.DeviceName), f.Device), f.Device} },
	"user":   func(f api.Flow) []string { return []string{model.Str(f.User)} },
	"app": func(f api.Flow) []string {
		return []string{cmp.Or(model.Str(f.App), portName(f.Protocol, model.Int(f.Port)))}
	},
	"destination": func(f api.Flow) []string {
		return []string{cmp.Or(model.Str(f.Host), f.Peer), f.Peer, siteOf(model.Str(f.Host))}
	},
	"country": func(f api.Flow) []string { return []string{model.Str(f.Country)} },
	"address": func(f api.Flow) []string { return []string{f.Device, f.Peer} },
	"port": func(f api.Flow) []string {
		return []string{number(model.Int(f.Port)), portName(f.Protocol, model.Int(f.Port))}
	},
	"protocol": func(f api.Flow) []string { return []string{f.Protocol} },
	"policy":   func(f api.Flow) []string { return []string{model.Str(f.Policy)} },
	"from":     func(f api.Flow) []string { return []string{model.Str(f.From)} },
	"to":       func(f api.Flow) []string { return []string{model.Str(f.To)} },
	"receive":  func(f api.Flow) []string { return []string{strconv.FormatInt(f.ReceiveBitsPerSecond, 10)} },
	"send":     func(f api.Flow) []string { return []string{strconv.FormatInt(f.SendBitsPerSecond, 10)} },
	"speed": func(f api.Flow) []string {
		return []string{strconv.FormatInt(f.ReceiveBitsPerSecond+f.SendBitsPerSecond, 10)}
	},
}

// countedFlows are the fields that have the same values again and again.
var countedFlows = []string{"device", "user", "app", "destination", "country", "port", "protocol", "policy", "from", "to"}

func number(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// pickFlows leaves what a search finds, in order, and counts its values.
func pickFlows(l api.FlowList, text, sort string, values int) api.FlowList {
	words := search.Parse(text, func(f string) bool { return flowFields[f] != nil })
	l.Flows = slices.DeleteFunc(l.Flows, func(f api.Flow) bool {
		return !words.Match(func(t search.Term) bool {
			if t.Field != "" {
				return slices.ContainsFunc(flowFields[t.Field](f), t.Is)
			}
			for _, of := range flowFields {
				if slices.ContainsFunc(of(f), t.In) {
					return true
				}
			}
			return false
		})
	})
	by, down := search.Order(cmp.Or(sort, "-speed"))
	slices.SortFunc(l.Flows, func(a, b api.Flow) int {
		return cmp.Or(search.Compare(flowFields[by](a)[0], flowFields[by](b)[0], down),
			cmp.Compare(b.SendBitsPerSecond+b.ReceiveBitsPerSecond, a.SendBitsPerSecond+a.ReceiveBitsPerSecond),
			strings.Compare(a.Device, b.Device), strings.Compare(a.Peer, b.Peer), cmp.Compare(model.Int(a.Port), model.Int(b.Port)), strings.Compare(a.Protocol, b.Protocol))
	})
	if values > 0 {
		top := []api.EventTop{}
		for _, k := range countedFlows {
			n := map[string]int{}
			for _, f := range l.Flows {
				if v := flowFields[k](f)[0]; v != "" {
					n[v]++
				}
			}
			t := api.EventTop{Field: k, Values: []api.EventCount{}}
			for v, c := range n {
				t.Values = append(t.Values, api.EventCount{Value: v, Count: c})
			}
			slices.SortFunc(t.Values, func(a, b api.EventCount) int {
				return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Value, b.Value))
			})
			t.Values = t.Values[:min(len(t.Values), values)]
			top = append(top, t)
		}
		l.Top = &top
	}
	l.Total = len(l.Flows)
	l.Flows = l.Flows[:min(l.Total, mostFlows)]
	return l
}
