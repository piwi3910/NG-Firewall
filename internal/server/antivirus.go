package server

import (
	"context"
	"strconv"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetAntivirusStatus(ctx context.Context, _ api.GetAntivirusStatusRequestObject) (api.GetAntivirusStatusResponseObject, error) {
	return api.GetAntivirusStatus200JSONResponse(s.antivirus(ctx)), nil
}

func (s *Server) antivirus(ctx context.Context) api.AntivirusStatus {
	c, _ := s.engine.Running()
	if !model.Scans(model.Effective(c)) {
		return api.AntivirusStatus{}
	}
	n := s.Decryption.Scans(ctx)
	out := api.AntivirusStatus{Active: true, Scanned: n.Scanned, Found: n.Found, Stopped: n.Stopped, Skipped: n.Skipped, Failed: n.Failed}
	v, err := s.Scanner.Version(ctx)
	if err != nil {
		return out
	}
	out.Ready, out.Version = true, &v.Engine
	if v.Signatures > 0 {
		out.Signatures = model.Ptr(strconv.Itoa(v.Signatures))
	}
	if !v.Built.IsZero() {
		out.SignaturesFrom = &v.Built
	}
	return out
}
