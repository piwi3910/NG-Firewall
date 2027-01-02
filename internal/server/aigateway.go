package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (s *Server) GetAiGatewayStatus(context.Context, api.GetAiGatewayStatusRequestObject) (api.GetAiGatewayStatusResponseObject, error) {
	return api.GetAiGatewayStatus200JSONResponse(s.AiGateway.Status()), nil
}

// gatewayError says what the page can do about err.
func gatewayError(err error) error {
	switch {
	case errors.Is(err, aigateway.ErrOff), errors.Is(err, aigateway.ErrUnknown):
		return fail(http.StatusNotFound, "%s", sentence(err.Error()))
	case err != nil:
		return fail(http.StatusBadGateway, "%s", sentence(err.Error()))
	}
	return nil
}

func (s *Server) GetAiUsage(ctx context.Context, r api.GetAiUsageRequestObject) (api.GetAiUsageResponseObject, error) {
	back := api.HistoryRangeDay
	if r.Params.Range != nil {
		back = *r.Params.Range
	}
	u, err := s.AiGateway.Usage(ctx, back)
	if err != nil {
		return nil, gatewayError(err)
	}
	return api.GetAiUsage200JSONResponse(u), nil
}

func (s *Server) GetAiProviderModels(ctx context.Context, r api.GetAiProviderModelsRequestObject) (api.GetAiProviderModelsResponseObject, error) {
	l, err := s.AiGateway.Models(ctx, r.Name)
	if err != nil {
		return nil, gatewayError(err)
	}
	return api.GetAiProviderModels200JSONResponse(l), nil
}

func (s *Server) GetAiPromptClasses(ctx context.Context, _ api.GetAiPromptClassesRequestObject) (api.GetAiPromptClassesResponseObject, error) {
	l, err := s.AiGateway.Classes(ctx)
	if err != nil {
		return nil, gatewayError(err)
	}
	return api.GetAiPromptClasses200JSONResponse(l), nil
}
