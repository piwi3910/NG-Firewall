package server

import (
	"context"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func (s *Server) GetRadiusStatus(context.Context, api.GetRadiusStatusRequestObject) (api.GetRadiusStatusResponseObject, error) {
	return api.GetRadiusStatus200JSONResponse(s.Radius.Status(s.engine.Effective())), nil
}
