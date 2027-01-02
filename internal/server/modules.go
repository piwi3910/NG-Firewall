package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/catalog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/platform"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

func (s *Server) GetEvents(ctx context.Context, r api.GetEventsRequestObject) (api.GetEventsResponseObject, error) {
	q := query(ctx, r.Params.Kind, r.Params.Part, r.Params.Search, r.Params.Since, r.Params.Until)
	q.Limit = 100
	if r.Params.After != nil {
		q.After = *r.Params.After
	}
	if r.Params.Before != nil {
		q.Before = *r.Params.Before
	}
	if r.Params.Limit != nil {
		q.Limit = min(max(*r.Params.Limit, 1), 1000)
	}
	if q.Sort = model.Str(r.Params.Sort); !traffic.Sorts(q.Sort) {
		return nil, fail(http.StatusBadRequest, "The log cannot be sorted by %q", q.Sort)
	}
	return api.GetEvents200JSONResponse(s.events(kindOf(r.Params.Kind)).Find(q)), nil
}

func kindOf(k *api.EventKind) api.EventKind {
	if k == nil {
		return ""
	}
	return *k
}

// events chooses the log. The one with every connection is apart, so that it
// does not push out what somebody wanted to have logged.
func (s *Server) events(kind api.EventKind) *traffic.Log {
	if kind == api.EventKindService {
		return s.Traffic.Services
	}
	if kind != api.EventKindConnection {
		return s.Traffic
	}
	if all := s.Traffic.All.Load(); all != nil {
		return all
	}
	return &traffic.Log{}
}

func query(ctx context.Context, kind *api.EventKind, part *api.LogPart, search *string, since, until *time.Time) traffic.Query {
	q := traffic.Query{Search: model.Str(search)}
	if kind != nil && *kind != api.EventKindService { // that log also has the system events
		q.Kind = *kind
	}
	if part != nil {
		q.Part = *part
	}
	// The same people as for the audit record, where these come from.
	if from(ctx).Rights&model.Manage == 0 {
		q.Hide = api.LogPartChanges
	}
	if since != nil {
		q.Since = *since
	}
	if until != nil {
		q.Until = *until
	}
	return q
}

func (s *Server) GetEventSummary(ctx context.Context, r api.GetEventSummaryRequestObject) (api.GetEventSummaryResponseObject, error) {
	values, err := between("values", r.Params.Values, 1, 200, 8)
	if err != nil {
		return nil, err
	}
	return api.GetEventSummary200JSONResponse(s.events(kindOf(r.Params.Kind)).Summary(query(ctx, r.Params.Kind, r.Params.Part, r.Params.Search, r.Params.Since, r.Params.Until), values, time.Now())), nil
}

func (s *Server) GetModules(context.Context, api.GetModulesRequestObject) (api.GetModulesResponseObject, error) {
	return api.GetModules200JSONResponse(s.Platform.Modules()), nil
}

func (s *Server) GetContainers(context.Context, api.GetContainersRequestObject) (api.GetContainersResponseObject, error) {
	out, c := s.Platform.Containers(), s.engine.Effective()
	for i := range out {
		for _, x := range model.Containers(c) {
			if x.Name == out[i].Name {
				catalog.Describe(&out[i], x, c, leased)
			}
		}
	}
	return api.GetContainers200JSONResponse(out), nil
}

func (s *Server) GetIpsStatus(ctx context.Context, _ api.GetIpsStatusRequestObject) (api.GetIpsStatusResponseObject, error) {
	return api.GetIpsStatus200JSONResponse(s.Ips.Status(ctx)), nil
}

func (s *Server) UpdateSignatures(context.Context, api.UpdateSignaturesRequestObject) (api.UpdateSignaturesResponseObject, error) {
	if err := s.Ips.Update(); err != nil {
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	return api.UpdateSignatures202Response{}, nil
}

func (s *Server) GetHostDevices(context.Context, api.GetHostDevicesRequestObject) (api.GetHostDevicesResponseObject, error) {
	return api.GetHostDevices200JSONResponse(s.Hardware.HostDeviceStatus(s.engine.Effective())), nil
}

func (s *Server) GetVirtualMachines(context.Context, api.GetVirtualMachinesRequestObject) (api.GetVirtualMachinesResponseObject, error) {
	out, c := s.Platform.LookMachines(), s.engine.Effective()
	for i := range out {
		for _, x := range model.Machines(c) {
			if x.Name == out[i].Name {
				catalog.DescribeMachine(&out[i], x, c, leased)
			}
		}
	}
	return api.GetVirtualMachines200JSONResponse(out), nil
}

func (s *Server) RestartVirtualMachine(ctx context.Context, r api.RestartVirtualMachineRequestObject) (api.RestartVirtualMachineResponseObject, error) {
	from(ctx).detail = r.Name
	if err := s.Platform.RestartMachine(ctx, r.Name, model.Bool(r.Params.Force)); errors.Is(err, platform.ErrNotRunning) {
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	} else if err != nil {
		return nil, err
	}
	return api.RestartVirtualMachine202Response{}, nil
}
