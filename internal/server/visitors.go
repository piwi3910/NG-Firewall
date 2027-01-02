package server

import (
	"context"
	"errors"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	portal "github.com/azrtydxb/Kuvryn-Guard/internal/portal/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/visitors"
)

// UseVisitors connects the sign-in before published servers to the users.
func (s *Server) UseVisitors(m *visitors.Manager) {
	s.Visitors = m
	m.Auth = s.auth
	m.Log = func(user, address, detail string, err error) {
		c := &caller{addr: address, detail: detail}
		c.Name = user
		s.record(c, "Sign in to a published server", err)
	}
	m.Changed = func(user, address, action string, err error) {
		c := &caller{addr: address}
		c.Name = user
		s.record(c, action, err)
	}
}

func (s *Server) GetVisitors(ctx context.Context, _ api.GetVisitorsRequestObject) (api.GetVisitorsResponseObject, error) {
	c := from(ctx)
	all := s.Visitors.Status()
	if c.Rights&model.Manage == 0 {
		all = slices.DeleteFunc(all, func(v api.Visitor) bool { return v.User != c.Name })
	}
	return api.GetVisitors200JSONResponse(all), nil
}

func (s *Server) EndVisitor(ctx context.Context, r api.EndVisitorRequestObject) (api.EndVisitorResponseObject, error) {
	from(ctx).detail = r.User
	if err := s.Visitors.End(ctx, r.User); errors.Is(err, visitors.ErrNotFound) {
		return nil, fail(404, "%s", sentence(err.Error()))
	} else if err != nil {
		return nil, err
	}
	return api.EndVisitor204Response{}, nil
}

// UsePortal connects the SSL VPN portal to the audit record.
func (s *Server) UsePortal(b *portal.Broker) {
	s.Portal = b
	b.Record = func(user, address, action, detail string, err error) {
		c := &caller{addr: address, detail: detail}
		c.Name = user
		s.record(c, action, err)
	}
}

func (s *Server) GetPortalStatus(context.Context, api.GetPortalStatusRequestObject) (api.GetPortalStatusResponseObject, error) {
	return api.GetPortalStatus200JSONResponse(s.Portal.Status()), nil
}
