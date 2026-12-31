package server

import (
	"context"
	"net/http"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// aiScreens shows what the AI gateway was used for to who may see the
// configuration.
func (s *Server) aiScreens(w http.ResponseWriter, r *http.Request) {
	c := from(r.Context())
	switch {
	case !c.signedIn:
		writeError(w, fail(http.StatusUnauthorized, "Sign in first"))
	case c.NeedsTwoFactor:
		writeError(w, fail(http.StatusForbidden, "Set up your second factor first"))
	case c.Rights&(model.Read|model.Operate) == 0:
		writeError(w, fail(http.StatusForbidden, "Your role does not allow this"))
	case s.AiGateway == nil:
		writeError(w, fail(http.StatusNotFound, "There is no AI gateway"))
	default:
		s.AiGateway.Screens(w, r, c.Name)
	}
}

func (s *Server) GetAiGatewayStatus(context.Context, api.GetAiGatewayStatusRequestObject) (api.GetAiGatewayStatusResponseObject, error) {
	return api.GetAiGatewayStatus200JSONResponse(s.AiGateway.Status()), nil
}
