package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/feeds"
)

func (s *Server) GetThreatFeeds(context.Context, api.GetThreatFeedsRequestObject) (api.GetThreatFeedsResponseObject, error) {
	out := api.GetThreatFeeds200JSONResponse{}
	for _, f := range feeds.All {
		out = append(out, f.ThreatFeed)
	}
	for _, f := range feeds.AllSignatures {
		out = append(out, f.ThreatFeed)
	}
	return out, nil
}

func (s *Server) GetThreatStatus(context.Context, api.GetThreatStatusRequestObject) (api.GetThreatStatusResponseObject, error) {
	c := s.engine.Effective()
	return api.GetThreatStatus200JSONResponse(s.Threats.Status(c)), nil
}
