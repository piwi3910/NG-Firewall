package server

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (s *Server) GetBastionStatus(context.Context, api.GetBastionStatusRequestObject) (api.GetBastionStatusResponseObject, error) {
	return api.GetBastionStatus200JSONResponse(s.Bastion.Status()), nil
}

func (s *Server) EndSshSession(ctx context.Context, r api.EndSshSessionRequestObject) (api.EndSshSessionResponseObject, error) {
	from(ctx).detail = r.Id
	return api.EndSshSession204Response{}, s.Bastion.End(r.Id)
}

func (s *Server) TypeInSshSession(ctx context.Context, r api.TypeInSshSessionRequestObject) (api.TypeInSshSessionResponseObject, error) {
	if len(r.Body.Text) > 4096 {
		return nil, fail(http.StatusUnprocessableEntity, "Send up to 4096 characters at a time")
	}
	c := from(ctx)
	// Only the first one goes to the audit record, see guard.
	about, err := s.Bastion.Type(r.Id, c.Name, r.Body.Text)
	c.detail = about
	if errors.Is(err, broker.ErrNoScreen) {
		return nil, fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	return api.TypeInSshSession204Response{}, err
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
	if model.Bool(r.Params.Follow) {
		f, err := s.Bastion.Follow(r.Id)
		if err != nil {
			return nil, err
		}
		from(ctx).detail += ", live"
		context.AfterFunc(ctx, func() { _ = f.Close() }) // whoever watches is gone
		return watched{f}, nil
	}
	f, size, err := s.Bastion.Recording(r.Id)
	if err != nil {
		return nil, err
	}
	return api.GetSshRecording200ApplicationxAsciicastResponse{Body: f, ContentLength: size}, nil
}

// watched is a recording that goes on.
type watched struct{ io.ReadCloser }

// VisitGetSshRecordingResponse sends each line as soon as it is there.
func (f watched) VisitGetSshRecordingResponse(w http.ResponseWriter) error {
	defer f.Close()
	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(flushing{w, http.NewResponseController(w)}, f.ReadCloser)
	return nil
}

func (s *Server) DecideSshRequest(ctx context.Context, r api.DecideSshRequestRequestObject) (api.DecideSshRequestResponseObject, error) {
	c := from(ctx)
	c.detail = r.Id
	if m := r.Body.Minutes; m != nil && (*m < 1 || *m > 1440) {
		return nil, fail(http.StatusUnprocessableEntity, "Approve for 1 to 1440 minutes")
	}
	about, err := s.Bastion.Decide(r.Id, c.Name, *r.Body)
	if about != "" {
		c.detail = about
	}
	if errors.Is(err, broker.ErrOwnRequest) {
		return nil, fail(http.StatusForbidden, "%s", sentence(err.Error()))
	}
	return api.DecideSshRequest204Response{}, err
}
