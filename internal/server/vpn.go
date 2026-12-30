package server

import (
	"bytes"
	"context"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func (s *Server) GetVpnStatus(ctx context.Context, _ api.GetVpnStatusRequestObject) (api.GetVpnStatusResponseObject, error) {
	c, _ := s.engine.Running()
	return api.GetVpnStatus200JSONResponse(s.VPN.Status(ctx, c)), nil
}

func (s *Server) AddVpnClient(_ context.Context, r api.AddVpnClientRequestObject) (api.AddVpnClientResponseObject, error) {
	c, err := s.engine.AddVPNClient(r.Interface, *r.Body)
	return api.AddVpnClient200JSONResponse(c), err
}

func (s *Server) GetVpnCa(context.Context, api.GetVpnCaRequestObject) (api.GetVpnCaResponseObject, error) {
	b, err := s.engine.VPNCertificate()
	if err != nil {
		return nil, err
	}
	return api.GetVpnCa200ApplicationxPemFileResponse{Body: bytes.NewReader(b), ContentLength: int64(len(b))}, nil
}
