package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetMonitorStatus(context.Context, api.GetMonitorStatusRequestObject) (api.GetMonitorStatusResponseObject, error) {
	return api.GetMonitorStatus200JSONResponse(s.Monitors.Status()), nil
}

// GetWatchdogStatus tells what the watchdog sees and did.
func (s *Server) GetWatchdogStatus(context.Context, api.GetWatchdogStatusRequestObject) (api.GetWatchdogStatusResponseObject, error) {
	return api.GetWatchdogStatus200JSONResponse(s.Watchdog.Status()), nil
}

// GetSwitched tells what actions turned on or off.
func (s *Server) GetSwitched(context.Context, api.GetSwitchedRequestObject) (api.GetSwitchedResponseObject, error) {
	return api.GetSwitched200JSONResponse(s.Monitors.Switched()), nil
}

// Turned commits what an action turns on or off, unless a central server insists on it.
func (s *Server) Turned(ctx context.Context, user, comment string, change func(c *model.Config) error) error {
	_, err := s.engine.Change(ctx, user, comment, 0, guarded(change, s.managed))
	return err
}
