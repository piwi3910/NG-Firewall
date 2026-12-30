package server

import (
	"context"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/apps"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func (s *Server) GetApps(context.Context, api.GetAppsRequestObject) (api.GetAppsResponseObject, error) {
	out := api.AppCatalog{Apps: []api.AppInfo{}, Categories: []api.AppCategory{}}
	for _, c := range apps.Categories {
		out.Categories = append(out.Categories, api.AppCategory{Name: c.Name, Title: c.Title})
	}
	for _, a := range apps.Builtin() {
		out.Apps = append(out.Apps, api.AppInfo{Name: a.Name, Title: a.Title, Category: a.Category})
	}
	c, _ := s.engine.Running()
	for _, a := range model.OwnApps(c) {
		out.Apps = append(out.Apps, api.AppInfo{Name: a.Name, Title: a.Title, Category: a.Category, Own: model.Ptr(true)})
	}
	return api.GetApps200JSONResponse(out), nil
}
