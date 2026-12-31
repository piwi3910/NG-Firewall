package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/central"
	"github.com/piwi3910/NG-Firewall/internal/dnsfilter"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// UseFilter lets the screens of the DNS filter change the configuration.
func (s *Server) UseFilter(m *dnsfilter.Manager) {
	s.DnsFilter = m
	m.Blocked = func() string {
		if _, v := s.engine.Running(); v.ConfirmBy != nil {
			return sentence(engine.ErrPending.Error())
		}
		return ""
	}
	m.Change = func(ctx context.Context, user, comment string, change func(*model.Config) error) error {
		v, err := s.engine.Change(ctx, user, comment, time.Duration(0), guarded(change, s.managed))
		if err == nil {
			s.audit.Add(api.AuditEntry{User: user, Action: comment, Detail: model.Ptr(fmt.Sprintf("version %d", v.Version)), Ok: true})
		}
		return err
	}
}

// guarded is change, unless guard refuses what it does. The filter then gets
// its earlier settings back, like after any change that cannot be saved.
func guarded(change func(*model.Config) error, guard engine.Guard) func(*model.Config) error {
	return func(c *model.Config) error {
		old := model.Clone(*c)
		if err := change(c); err != nil {
			return err
		}
		next := model.Clone(*c)
		model.Modernize(&next)
		err := guard(old, next)
		var m *central.Managed
		if errors.As(err, &m) {
			return engine.Problems{{Path: m.Path, Message: sentence(m.Error())}}
		}
		return err
	}
}

// filterScreens shows the screens of the DNS filter to who may see the
// configuration.
func (s *Server) filterScreens(w http.ResponseWriter, r *http.Request) {
	c := from(r.Context())
	switch {
	case !c.signedIn:
		writeError(w, fail(http.StatusUnauthorized, "Sign in first"))
	case c.NeedsTwoFactor:
		writeError(w, fail(http.StatusForbidden, "Set up your second factor first"))
	case c.Rights&(model.Read|model.Operate) == 0:
		writeError(w, fail(http.StatusForbidden, "Your role does not allow this"))
	case s.DnsFilter == nil:
		writeError(w, fail(http.StatusNotFound, "There is no DNS filter"))
	default:
		s.DnsFilter.Screens(w, r, c.Name, c.Rights&model.Operate != 0)
	}
}

func (s *Server) GetDnsFinds(context.Context, api.GetDnsFindsRequestObject) (api.GetDnsFindsResponseObject, error) {
	return api.GetDnsFinds200JSONResponse(s.DnsFilter.Finds()), nil
}

func (s *Server) DeleteDnsFind(ctx context.Context, r api.DeleteDnsFindRequestObject) (api.DeleteDnsFindResponseObject, error) {
	if !s.DnsFilter.Forget(ctx, r.Params.Device, model.Str(r.Params.Domain)) {
		return nil, fail(http.StatusNotFound, "Nothing suspicious is known about this device and domain")
	}
	return api.DeleteDnsFind204Response{}, nil
}

func (s *Server) GetDnsFilterStatus(context.Context, api.GetDnsFilterStatusRequestObject) (api.GetDnsFilterStatusResponseObject, error) {
	return api.GetDnsFilterStatus200JSONResponse(s.DnsFilter.Status()), nil
}
