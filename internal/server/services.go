package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetKnownAddresses(context.Context, api.GetKnownAddressesRequestObject) (api.GetKnownAddressesResponseObject, error) {
	return api.GetKnownAddresses200JSONResponse(model.KnownAddresses()), nil
}

func (s *Server) GetKnownFileTypes(context.Context, api.GetKnownFileTypesRequestObject) (api.GetKnownFileTypesResponseObject, error) {
	return api.GetKnownFileTypes200JSONResponse(model.KnownFileTypes()), nil
}

func (s *Server) GetServices(context.Context, api.GetServicesRequestObject) (api.GetServicesResponseObject, error) {
	out := api.ServiceCatalog{Services: []api.ServiceInfo{}, Categories: []api.ServiceCategory{}}
	for _, c := range model.ServiceCategories {
		out.Categories = append(out.Categories, api.ServiceCategory{Name: c.Name, Title: c.Title})
	}
	for _, k := range model.KnownServices() {
		x := api.ServiceInfo{Name: k.Name, Title: k.Title, Category: k.Category, Protocol: string(k.Protocol), Ports: k.Ports, Members: k.Members}
		if k.PartOf != "" {
			x.PartOf = &k.PartOf
		}
		out.Services = append(out.Services, x)
	}
	return api.GetServices200JSONResponse(out), nil
}
