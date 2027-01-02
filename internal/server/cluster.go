package server

import (
	"context"
	"net/http"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetClusterStatus(context.Context, api.GetClusterStatusRequestObject) (api.GetClusterStatusResponseObject, error) {
	return api.GetClusterStatus200JSONResponse(s.Cluster.Status()), nil
}

func memberName(name string) error {
	if !model.ObjectName(name) {
		return fail(http.StatusUnprocessableEntity, "Name the member with up to 31 letters, digits, dashes and underscores, starting with a letter")
	}
	return nil
}

func (s *Server) CreateCluster(ctx context.Context, r api.CreateClusterRequestObject) (api.CreateClusterResponseObject, error) {
	from(ctx).detail = r.Body.Name
	if err := memberName(r.Body.Name); err != nil {
		return nil, err
	}
	return api.CreateCluster204Response{}, unprocessable(s.Cluster.Create(ctx, from(ctx).Name, r.Body.Name, r.Body.Link))
}

func (s *Server) InviteMember(ctx context.Context, r api.InviteMemberRequestObject) (api.InviteMemberResponseObject, error) {
	from(ctx).detail = r.Body.Name
	if err := memberName(r.Body.Name); err != nil {
		return nil, err
	}
	c, err := s.Cluster.Invite(r.Body.Name)
	return api.InviteMember200JSONResponse(c), unprocessable(err)
}

func (s *Server) JoinCluster(ctx context.Context, r api.JoinClusterRequestObject) (api.JoinClusterResponseObject, error) {
	return api.JoinCluster204Response{}, unprocessable(s.Cluster.Join(ctx, from(ctx).Name, r.Body.Code))
}

func (s *Server) LeaveCluster(ctx context.Context, _ api.LeaveClusterRequestObject) (api.LeaveClusterResponseObject, error) {
	return api.LeaveCluster204Response{}, unprocessable(s.Cluster.Leave(ctx, from(ctx).Name))
}

func (s *Server) RemoveMember(ctx context.Context, r api.RemoveMemberRequestObject) (api.RemoveMemberResponseObject, error) {
	from(ctx).detail = r.Name
	return api.RemoveMember204Response{}, unprocessable(s.Cluster.Remove(ctx, from(ctx).Name, r.Name))
}

func (s *Server) SetStandby(ctx context.Context, r api.SetStandbyRequestObject) (api.SetStandbyResponseObject, error) {
	from(ctx).detail = r.Name
	return api.SetStandby204Response{}, unprocessable(s.Cluster.SetStandby(ctx, r.Name, r.Body.Standby))
}
