package server

import (
	"context"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func (s *Server) GetMonitorStatus(context.Context, api.GetMonitorStatusRequestObject) (api.GetMonitorStatusResponseObject, error) {
	return api.GetMonitorStatus200JSONResponse(s.Monitors.Status()), nil
}

// GetWatchdogStatus tells what the watchdog sees and did.
func (s *Server) GetWatchdogStatus(context.Context, api.GetWatchdogStatusRequestObject) (api.GetWatchdogStatusResponseObject, error) {
	return api.GetWatchdogStatus200JSONResponse(s.Watchdog.Status()), nil
}
