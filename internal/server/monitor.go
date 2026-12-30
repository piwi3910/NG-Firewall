package server

import (
	"context"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func (s *Server) GetMonitorStatus(context.Context, api.GetMonitorStatusRequestObject) (api.GetMonitorStatusResponseObject, error) {
	return api.GetMonitorStatus200JSONResponse(s.Monitors.Status()), nil
}
