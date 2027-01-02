package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// GetTimeStatus describes the clock, its sources and who asks for the time.
func (s *Server) GetTimeStatus(ctx context.Context, _ api.GetTimeStatusRequestObject) (api.GetTimeStatusResponseObject, error) {
	return api.GetTimeStatus200JSONResponse(s.Clock.Status(ctx)), nil
}

// GetTimeDevices lists what a time source can use.
func (s *Server) GetTimeDevices(context.Context, api.GetTimeDevicesRequestObject) (api.GetTimeDevicesResponseObject, error) {
	return api.GetTimeDevices200JSONResponse(s.Clock.Devices()), nil
}

// GetPtpAbilities tells what each port can do for PTP.
func (s *Server) GetPtpAbilities(context.Context, api.GetPtpAbilitiesRequestObject) (api.GetPtpAbilitiesResponseObject, error) {
	return api.GetPtpAbilities200JSONResponse(s.Clock.Abilities()), nil
}
