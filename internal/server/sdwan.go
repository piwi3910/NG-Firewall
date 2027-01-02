package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// GetAccelerationStatus tells what is accelerated.
func (s *Server) GetAccelerationStatus(context.Context, api.GetAccelerationStatusRequestObject) (api.GetAccelerationStatusResponseObject, error) {
	return api.GetAccelerationStatus200JSONResponse(s.Acceleration.Status()), nil
}

func (s *Server) GetSdwanStatus(context.Context, api.GetSdwanStatusRequestObject) (api.GetSdwanStatusResponseObject, error) {
	return api.GetSdwanStatus200JSONResponse(s.Sdwan.Status()), nil
}
