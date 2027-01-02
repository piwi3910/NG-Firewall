package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetApps(context.Context, api.GetAppsRequestObject) (api.GetAppsResponseObject, error) {
	out := api.AppCatalog{Apps: []api.AppInfo{}, Categories: []api.AppCategory{}}
	for _, c := range apps.Categories {
		out.Categories = append(out.Categories, api.AppCategory{Name: c.Name, Title: c.Title})
	}
	c, _ := s.engine.Running()
	own := map[string]bool{}
	for _, a := range model.OwnApps(c) {
		own[a.Name] = true
	}
	for _, a := range apps.New(model.OwnApps(c)).Apps {
		i := api.AppInfo{Name: a.Name, Title: a.Title, Category: a.Category}
		if own[a.Name] {
			i.Own = model.Ptr(true)
		}
		if len(a.PartOf) > 0 {
			i.PartOf = &a.PartOf
		}
		out.Apps = append(out.Apps, i)
	}
	return api.GetApps200JSONResponse(out), nil
}
