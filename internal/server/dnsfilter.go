package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/central"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsfilter"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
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

// filterError says what the page can do about err.
func filterError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, dnsfilter.ErrOff), errors.Is(err, dnsfilter.ErrUnknown):
		return fail(http.StatusNotFound, "%s", sentence(err.Error()))
	case errors.Is(err, dnsfilter.ErrStarting):
		return fail(http.StatusBadGateway, "%s", sentence(err.Error()))
	}
	return fail(http.StatusConflict, "%s", sentence(err.Error()))
}

func (s *Server) nameOf(ctx context.Context) func(string) string {
	names := s.deviceNames(ctx, s.engine.Effective())
	return func(address string) string {
		name, _ := names(address)
		return name
	}
}

func (s *Server) GetDnsActivity(ctx context.Context, r api.GetDnsActivityRequestObject) (api.GetDnsActivityResponseObject, error) {
	back := api.DnsRangeHour
	if r.Params.Range != nil {
		back = *r.Params.Range
	}
	a, err := s.DnsFilter.Activity(ctx, back, s.nameOf(ctx))
	if err != nil {
		return nil, filterError(err)
	}
	return api.GetDnsActivity200JSONResponse(a), nil
}

func (s *Server) GetDnsQuestions(ctx context.Context, r api.GetDnsQuestionsRequestObject) (api.GetDnsQuestionsResponseObject, error) {
	q, err := s.DnsFilter.Questions(ctx, r.Params, s.nameOf(ctx))
	if err != nil {
		return nil, filterError(err)
	}
	return api.GetDnsQuestions200JSONResponse(q), nil
}

func (s *Server) GetDnsLists(ctx context.Context, _ api.GetDnsListsRequestObject) (api.GetDnsListsResponseObject, error) {
	l, err := s.DnsFilter.Lists(ctx)
	if err != nil {
		return nil, filterError(err)
	}
	return api.GetDnsLists200JSONResponse(l), nil
}

func (s *Server) RefreshDnsList(ctx context.Context, r api.RefreshDnsListRequestObject) (api.RefreshDnsListResponseObject, error) {
	if err := s.DnsFilter.Refresh(ctx, r.Name); err != nil {
		return nil, filterError(err)
	}
	return api.RefreshDnsList204Response{}, nil
}

func (s *Server) GetDnsZones(ctx context.Context, _ api.GetDnsZonesRequestObject) (api.GetDnsZonesResponseObject, error) {
	z, err := s.DnsFilter.Zones(ctx)
	if err != nil {
		return nil, filterError(err)
	}
	return api.GetDnsZones200JSONResponse(z), nil
}

func (s *Server) RunDnsZoneAction(ctx context.Context, r api.RunDnsZoneActionRequestObject) (api.RunDnsZoneActionResponseObject, error) {
	if !r.Action.Valid() {
		return nil, fail(http.StatusUnprocessableEntity, "Choose refresh, renew-key, renew-main-key or main-key-known")
	}
	if err := s.DnsFilter.RunZone(ctx, r.Name, r.Action); err != nil {
		return nil, filterError(err)
	}
	return api.RunDnsZoneAction204Response{}, nil
}
