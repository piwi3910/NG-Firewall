package server

import (
	"context"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/feeds"
)

func (s *Server) GetThreatFeeds(context.Context, api.GetThreatFeedsRequestObject) (api.GetThreatFeedsResponseObject, error) {
	out := api.GetThreatFeeds200JSONResponse{}
	for _, f := range feeds.All {
		out = append(out, f.ThreatFeed)
	}
	return out, nil
}

func (s *Server) GetThreatStatus(context.Context, api.GetThreatStatusRequestObject) (api.GetThreatStatusResponseObject, error) {
	c, _ := s.engine.Running()
	return api.GetThreatStatus200JSONResponse(s.Threats.Status(c)), nil
}
