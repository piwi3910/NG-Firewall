package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// GetMobileStatus describes the mobile connections.
func (s *Server) GetMobileStatus(context.Context, api.GetMobileStatusRequestObject) (api.GetMobileStatusResponseObject, error) {
	return api.GetMobileStatus200JSONResponse(s.Mobile.Status()), nil
}

// GetUpsStatus describes the battery backup.
func (s *Server) GetUpsStatus(context.Context, api.GetUpsStatusRequestObject) (api.GetUpsStatusResponseObject, error) {
	return api.GetUpsStatus200JSONResponse(s.Ups.Status()), nil
}
