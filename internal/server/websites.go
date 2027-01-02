package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

func (s *Server) GetWebCategories(context.Context, api.GetWebCategoriesRequestObject) (api.GetWebCategoriesResponseObject, error) {
	return api.GetWebCategories200JSONResponse{Categories: s.Websites.Status(), Credit: websites.Credit, Terms: websites.Terms}, nil
}

func (s *Server) CheckWebsite(_ context.Context, r api.CheckWebsiteRequestObject) (api.CheckWebsiteResponseObject, error) {
	return api.CheckWebsite200JSONResponse(s.Websites.Check(r.Params.Site)), nil
}
