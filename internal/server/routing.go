package server

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/routes"
	"github.com/azrtydxb/Kuvryn-Guard/internal/sdwan"
)

// routeReader knows the routing tables of the configuration in force.
func (s *Server) routeReader() routes.Reader {
	c := s.engine.Effective()
	r := routes.Reader{Tables: render.PathTables(c)}
	r.Tables[254], r.Tables[sdwan.DefaultTable] = "main", "sdwan"
	for _, v := range model.List(c.Vrfs) {
		r.Tables[model.VrfTable(v.Name)] = v.Name
		r.Vrfs = append(r.Vrfs, v.Name)
	}
	if slices.ContainsFunc(model.RoutingTables(c), model.RoutingIn.Dynamic) {
		r.FRR = routes.Vtysh
	}
	return r
}

// GetRoutes lists the routes the kernel uses, which are the ones that count,
// and those that FRRouting would use without them.
func (s *Server) GetRoutes(ctx context.Context, r api.GetRoutesRequestObject) (api.GetRoutesResponseObject, error) {
	q := routes.Query{Table: model.Str(r.Params.Table), Protocol: model.Str(r.Params.Protocol), Search: model.Str(r.Params.Search), Sort: model.Str(r.Params.Sort)}
	var err error
	if q.Limit, err = between("limit", r.Params.Limit, 1, 1000, 1000); err != nil {
		return nil, err
	}
	if q.Offset, err = between("offset", r.Params.Offset, 0, 100_000, 0); err != nil {
		return nil, err
	}
	if q.Values, err = between("values", r.Params.Values, 0, 200, 0); err != nil {
		return nil, err
	}
	if !routes.Sorts(q.Sort) {
		return nil, fail(http.StatusBadRequest, "Routes cannot be sorted by %q", q.Sort)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, err := s.routeReader().List(ctx, q)
	return api.GetRoutes200JSONResponse(t), err
}

// FindRoute asks the kernel which route an address takes.
func (s *Server) FindRoute(ctx context.Context, r api.FindRouteRequestObject) (api.FindRouteResponseObject, error) {
	to, err := netip.ParseAddr(strings.TrimSpace(r.Params.Address))
	if err != nil || to.Zone() != "" {
		return nil, fail(http.StatusUnprocessableEntity, "%q is not an address, such as 192.0.2.7", r.Params.Address)
	}
	reader, vrf := s.routeReader(), model.Str(r.Params.Table)
	if vrf == "main" {
		vrf = ""
	}
	if vrf != "" && !slices.Contains(reader.Vrfs, vrf) {
		return nil, fail(http.StatusUnprocessableEntity, "There is no VRF %s. Other tables belong to policies, which choose them for some traffic", vrf)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	f, err := reader.Find(ctx, to.Unmap(), vrf)
	return api.FindRoute200JSONResponse(f), err
}
