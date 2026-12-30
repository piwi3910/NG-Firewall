package server

import (
	"context"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func (s *Server) GetSdwanStatus(context.Context, api.GetSdwanStatusRequestObject) (api.GetSdwanStatusResponseObject, error) {
	return api.GetSdwanStatus200JSONResponse(s.Sdwan.Status()), nil
}
