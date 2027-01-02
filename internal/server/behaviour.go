package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/behaviour"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// followBehaviour gives the configuration to what learns the devices.
func (s *Server) followBehaviour(c model.Config) {
	m := s.Reports.Behaviour
	if m == nil {
		return
	}
	b, on := model.Behaviour(c)
	if !on {
		m.Follow(c, nil, nil, nil)
		return
	}
	var ports []string
	for _, i := range inside(c) {
		ports = append(ports, i.Interface)
	}
	var except func(string, netip.Addr) bool
	if names := model.List(b.Exceptions); len(names) > 0 {
		contents := s.engine.Contents(c)
		var ranges []ipset.Range
		var macs []string
		for _, n := range names {
			ranges = append(ranges, contents[n]...)
			macs = append(macs, objects.MACs(c, n)...)
		}
		ranges = ipset.Merge(ranges)
		except = func(device string, a netip.Addr) bool {
			return ipset.Contains(ranges, a) || slices.ContainsFunc(macs, func(m string) bool { return strings.EqualFold(m, device) })
		}
	}
	m.Follow(c, ports, except, s.Reports.store)
}

func (s *Server) GetBehaviour(context.Context, api.GetBehaviourRequestObject) (api.GetBehaviourResponseObject, error) {
	out := api.BehaviourStatus{Findings: []api.BehaviourFinding{}, Devices: []api.BehaviourDevice{}}
	if s.Reports != nil && s.Reports.Behaviour != nil {
		out = s.Reports.Behaviour.Status()
	}
	c := s.engine.Effective()
	out.Waits = c.Behaviour != nil && model.Bool(c.Behaviour.Enabled) && !model.Reports(c)
	if s.Quarantine != nil {
		for i := range out.Findings {
			_, out.Findings[i].Quarantined = s.Quarantine.Holds(out.Findings[i].Device)
		}
	}
	return api.GetBehaviour200JSONResponse(out), nil
}

func (s *Server) AcceptBehaviour(ctx context.Context, r api.AcceptBehaviourRequestObject) (api.AcceptBehaviourResponseObject, error) {
	if s.Reports == nil || s.Reports.Behaviour == nil {
		return nil, fail(http.StatusNotFound, "There is no such entry")
	}
	f, err := s.Reports.Behaviour.Accept(r.Id)
	if errors.Is(err, behaviour.ErrNotFound) {
		return nil, fail(http.StatusNotFound, "There is no such entry")
	} else if err != nil {
		return nil, err
	}
	from(ctx).detail = f.Text
	if s.Quarantine != nil {
		if why, in := s.Quarantine.Holds(f.Device); in && why == f.Check {
			return api.AcceptBehaviour204Response{}, quarantineError(s.Quarantine.Release(ctx, f.Device, from(ctx).Name))
		}
	}
	return api.AcceptBehaviour204Response{}, nil
}

func (s *Server) RelearnBehaviour(ctx context.Context, r api.RelearnBehaviourRequestObject) (api.RelearnBehaviourResponseObject, error) {
	from(ctx).detail = r.Device
	if s.Reports == nil || s.Reports.Behaviour == nil || s.Reports.Behaviour.Forget(r.Device) != nil {
		return nil, fail(http.StatusNotFound, "There is no such device")
	}
	return api.RelearnBehaviour204Response{}, nil
}
