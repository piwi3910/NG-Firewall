package server

import (
	"context"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (s *Server) GetBastionStatus(context.Context, api.GetBastionStatusRequestObject) (api.GetBastionStatusResponseObject, error) {
	return api.GetBastionStatus200JSONResponse(s.Bastion.Status()), nil
}

func (s *Server) EndSshSession(ctx context.Context, r api.EndSshSessionRequestObject) (api.EndSshSessionResponseObject, error) {
	from(ctx).detail = r.Id
	return api.EndSshSession204Response{}, s.Bastion.End(r.Id)
}

func (s *Server) ForgetSshHostKey(ctx context.Context, r api.ForgetSshHostKeyRequestObject) (api.ForgetSshHostKeyResponseObject, error) {
	from(ctx).detail = r.Name
	return api.ForgetSshHostKey204Response{}, s.Bastion.Forget(r.Name)
}

func (s *Server) GetSshRecordings(context.Context, api.GetSshRecordingsRequestObject) (api.GetSshRecordingsResponseObject, error) {
	l, err := s.Bastion.Recordings()
	return api.GetSshRecordings200JSONResponse(l), err
}

func (s *Server) GetSshRecording(ctx context.Context, r api.GetSshRecordingRequestObject) (api.GetSshRecordingResponseObject, error) {
	from(ctx).detail = r.Id
	f, size, err := s.Bastion.Recording(r.Id)
	if err != nil {
		return nil, err
	}
	return api.GetSshRecording200ApplicationxAsciicastResponse{Body: f, ContentLength: size}, nil
}
