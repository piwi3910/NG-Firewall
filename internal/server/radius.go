package server

import (
	"context"
	"net/http"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetRadiusStatus(context.Context, api.GetRadiusStatusRequestObject) (api.GetRadiusStatusResponseObject, error) {
	c := s.engine.Effective()
	out := s.Radius.Status(c)
	if model.RadiusRemote(c) {
		names := []string{}
		for _, x := range model.RadiusDefault(c) {
			names = append(names, x.Name)
		}
		out.Remote = &names
	}
	return api.GetRadiusStatus200JSONResponse(out), nil
}

func (s *Server) TestRadiusServer(ctx context.Context, r api.TestRadiusServerRequestObject) (api.TestRadiusServerResponseObject, error) {
	c := model.Effective(s.engine.DraftConfig())
	l := model.RadiusServers(c)
	i := slices.IndexFunc(l, func(x api.RadiusServer) bool { return x.Name == r.Name })
	if i < 0 {
		return nil, fail(http.StatusNotFound, "There is no remote RADIUS server named %s", r.Name)
	}
	name, password := "", ""
	if r.Body != nil {
		name, password = model.Str(r.Body.Username), model.Str(r.Body.Password)
	}
	if name != "" && password == "" || len(name) > 253 || len(password) > 128 {
		return nil, fail(http.StatusUnprocessableEntity, "Enter a user name and a password of up to 128 characters, or neither")
	}
	from(ctx).detail = r.Name
	return api.TestRadiusServer200JSONResponse(s.auth.TestRadius(ctx, c, l[i], name, password)), nil
}
