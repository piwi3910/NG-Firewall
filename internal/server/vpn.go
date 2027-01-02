package server

import (
	"bytes"
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ddns"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetVpnStatus(ctx context.Context, _ api.GetVpnStatusRequestObject) (api.GetVpnStatusResponseObject, error) {
	c := s.engine.Effective()
	return api.GetVpnStatus200JSONResponse(s.VPN.Status(ctx, c)), nil
}

func (s *Server) AddVpnClient(_ context.Context, r api.AddVpnClientRequestObject) (api.AddVpnClientResponseObject, error) {
	c, err := s.engine.AddVPNClient(r.Interface, *r.Body)
	return api.AddVpnClient200JSONResponse(c), err
}

func (s *Server) ImportVpnFile(ctx context.Context, r api.ImportVpnFileRequestObject) (api.ImportVpnFileResponseObject, error) {
	out, err := s.engine.ImportVPN(r.Interface, *r.Body)
	from(ctx).detail = r.Interface
	return api.ImportVpnFile200JSONResponse(out), err
}

func (s *Server) GetVpnCa(context.Context, api.GetVpnCaRequestObject) (api.GetVpnCaResponseObject, error) {
	b, err := s.engine.VPNCertificate()
	if err != nil {
		return nil, err
	}
	return api.GetVpnCa200ApplicationxPemFileResponse{Body: bytes.NewReader(b), ContentLength: int64(len(b))}, nil
}

func (s *Server) GetPhoneVpn(context.Context, api.GetPhoneVpnRequestObject) (api.GetPhoneVpnResponseObject, error) {
	return api.GetPhoneVpn200JSONResponse(s.engine.PhoneVPN(ddns.Addresses)), nil
}

func (s *Server) AddPhone(ctx context.Context, r api.AddPhoneRequestObject) (api.AddPhoneResponseObject, error) {
	c, err := s.engine.AddPhone(ctx, from(ctx).Name, *r.Body, ddns.Addresses, func(change func(*model.Config) error) func(*model.Config) error {
		return guarded(change, s.managed)
	})
	if err == nil {
		from(ctx).detail = c.Name
	}
	return api.AddPhone200JSONResponse(c), err
}
