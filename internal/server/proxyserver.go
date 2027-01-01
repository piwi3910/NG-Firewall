package server

import (
	"context"
	"errors"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/auth"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/forward"
	"github.com/piwi3910/NG-Firewall/internal/identity"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// UseProxy lets the proxy for devices ask who somebody is, and logs what it
// refused.
func (s *Server) UseProxy(m *forward.Manager) {
	s.Forward = m
	m.Check = func(addr, user, password string) (identity.Entry, bool, error) {
		l, err := s.auth.Check(addr, user, password, "")
		// There is no way to ask for a code.
		wrong := errors.Is(err, auth.ErrWrong) || errors.Is(err, auth.ErrDisabled) || errors.Is(err, auth.ErrCodeNeeded)
		return identity.Entry{User: l.User, Groups: l.Groups}, wrong, err
	}
	m.Known = func(known []identity.Entry) { s.engine.Identities().Set("proxy", known) }
	s.Traffic.Arrived = func(in, source string) string {
		if !model.IsProxyInterface(in) {
			return in // reading the configuration for each packet takes too long
		}
		return model.BeforeProxy(s.engine.Effective(), in, source)
	}
	m.Refused = func(r forward.Refusal) {
		who := r.Source
		if r.User != "" {
			who = r.User + " at " + who
		}
		s.Traffic.System(events.Event{Time: time.Now(), Kind: "proxy-blocked", Name: r.Source, Text: "The proxy refused " + r.What + " for " + who + ": " + r.Why})
	}
}

func (s *Server) GetProxyStatus(ctx context.Context, _ api.GetProxyStatusRequestObject) (api.GetProxyStatusResponseObject, error) {
	return api.GetProxyStatus200JSONResponse(s.Forward.Status(ctx)), nil
}
