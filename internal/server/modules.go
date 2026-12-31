package server

import (
	"context"
	"net/http"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/catalog"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/traffic"
)

func (s *Server) GetEvents(_ context.Context, r api.GetEventsRequestObject) (api.GetEventsResponseObject, error) {
	q := traffic.Query{Search: model.Str(r.Params.Search), Limit: 100}
	if r.Params.Kind != nil {
		q.Kind = *r.Params.Kind
	}
	if r.Params.After != nil {
		q.After = *r.Params.After
	}
	if r.Params.Limit != nil {
		q.Limit = min(max(*r.Params.Limit, 1), 1000)
	}
	return api.GetEvents200JSONResponse(s.Traffic.Find(q)), nil
}

func (s *Server) GetModules(context.Context, api.GetModulesRequestObject) (api.GetModulesResponseObject, error) {
	return api.GetModules200JSONResponse(s.Platform.Modules()), nil
}

func (s *Server) GetContainers(context.Context, api.GetContainersRequestObject) (api.GetContainersResponseObject, error) {
	out, c := s.Platform.Containers(), s.engine.Effective()
	for i := range out {
		for _, x := range model.Containers(c) {
			if x.Name == out[i].Name {
				catalog.Describe(&out[i], x, c)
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
