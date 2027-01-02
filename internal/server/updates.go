package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/update"
)

// patience is how long the sender of a large file may pause.
const patience = time.Minute

// patient moves the deadline for reading while data keeps coming.
type patient struct {
	io.ReadCloser
	c *http.ResponseController
}

func (p patient) Read(b []byte) (int, error) {
	_ = p.c.SetReadDeadline(time.Now().Add(patience))
	return p.ReadCloser.Read(b)
}

// withUploads lets administrators send an update or a file for the TFTP server, which are far larger than
// other requests. Everything else goes to rest.
func withUploads(large, rest http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || !strings.HasSuffix(r.URL.Path, "/updates/file") && !strings.HasSuffix(r.URL.Path, "/boot-files") || from(r.Context()).Rights&model.Manage == 0 {
			rest.ServeHTTP(w, r)
			return
		}
		r.Body = patient{http.MaxBytesReader(w, r.Body, update.MaxSize), http.NewResponseController(w)}
		large.ServeHTTP(w, r)
	})
}

func updateError(err error) error {
	var tooBig *http.MaxBytesError
	switch {
	case err == nil, errors.As(err, &tooBig):
		return err
	case errors.Is(err, update.ErrBusy), errors.Is(err, update.ErrUnsupported):
		return fail(http.StatusConflict, "%s", sentence(err.Error()))
	}
	return fail(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
}

func (s *Server) GetUpdates(context.Context, api.GetUpdatesRequestObject) (api.GetUpdatesResponseObject, error) {
	return api.GetUpdates200JSONResponse(s.Updates.Status()), nil
}

func (s *Server) CheckUpdates(ctx context.Context, _ api.CheckUpdatesRequestObject) (api.CheckUpdatesResponseObject, error) {
	if !s.Updates.Status().Supported {
		return nil, updateError(update.ErrUnsupported)
	}
	// Asking everybody can take longer than a browser waits.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	s.Updates.Check(ctx)
	return api.CheckUpdates200JSONResponse(s.Updates.Status()), nil
}

func (s *Server) UploadUpdate(ctx context.Context, r api.UploadUpdateRequestObject) (api.UploadUpdateResponseObject, error) {
	f, err := s.Updates.Upload(r.Body)
	if err != nil {
		return nil, updateError(err)
	}
	from(ctx).detail = strings.TrimSpace(model.Str(f.Module) + " version " + f.Version)
	return api.UploadUpdate200JSONResponse(f), nil
}

func (s *Server) InstallUpdate(ctx context.Context, r api.InstallUpdateRequestObject) (api.InstallUpdateResponseObject, error) {
	from(ctx).detail = strings.TrimSpace(string(r.Body.Source) + " " + model.Str(r.Body.Name))
	if err := s.Updates.Install(r.Body.Source, model.Str(r.Body.Name), model.Bool(r.Body.Restart), model.Bool(r.Body.Complete)); err != nil {
		return nil, updateError(err)
	}
	return api.InstallUpdate202Response{}, nil
}

func (s *Server) StartSystem(ctx context.Context, r api.StartSystemRequestObject) (api.StartSystemResponseObject, error) {
	from(ctx).detail = r.Body.System
	if err := s.Updates.Start(r.Body.System); err != nil {
		return nil, updateError(err)
	}
	return api.StartSystem202Response{}, nil
}

func (s *Server) SynchronizeSystem(context.Context, api.SynchronizeSystemRequestObject) (api.SynchronizeSystemResponseObject, error) {
	if err := s.Updates.Synchronize(); err != nil {
		return nil, updateError(err)
	}
	return api.SynchronizeSystem202Response{}, nil
}

func (s *Server) GetDrives(context.Context, api.GetDrivesRequestObject) (api.GetDrivesResponseObject, error) {
	st, err := s.Updates.Drives()
	if err != nil {
		return nil, err
	}
	return api.GetDrives200JSONResponse(st), nil
}

func (s *Server) MirrorDrive(ctx context.Context, r api.MirrorDriveRequestObject) (api.MirrorDriveResponseObject, error) {
	from(ctx).detail = r.Body.Drive
	if err := s.Updates.MirrorDrive(r.Body.Drive); err != nil {
		return nil, updateError(err)
	}
	return api.MirrorDrive202Response{}, nil
}

func (s *Server) RemoveDrive(ctx context.Context, r api.RemoveDriveRequestObject) (api.RemoveDriveResponseObject, error) {
	from(ctx).detail = r.Body.Drive
	if err := s.Updates.RemoveDrive(r.Body.Drive); err != nil {
		return nil, updateError(err)
	}
	return api.RemoveDrive202Response{}, nil
}
