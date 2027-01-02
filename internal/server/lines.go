package server

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/linetest"
)

// GetInternetLines tells about the speed, delay and outages of internet connections.
func (s *Server) GetInternetLines(context.Context, api.GetInternetLinesRequestObject) (api.GetInternetLinesResponseObject, error) {
	return api.GetInternetLines200JSONResponse(s.Lines.Status()), nil
}

// GetSpeedTest tells how far the speed test is that runs now.
func (s *Server) GetSpeedTest(context.Context, api.GetSpeedTestRequestObject) (api.GetSpeedTestResponseObject, error) {
	return api.GetSpeedTest200JSONResponse(s.Lines.Progress()), nil
}

// StartSpeedTest tests a line with the running settings. The line does not need any.
func (s *Server) StartSpeedTest(ctx context.Context, r api.StartSpeedTestRequestObject) (api.StartSpeedTestResponseObject, error) {
	n := r.Body.Interface
	from(ctx).detail = n
	if !slices.ContainsFunc(s.engine.Effective().Interfaces, func(i api.Interface) bool { return i.Name == n }) {
		return nil, fail(http.StatusNotFound, "There is no interface named %q in the running configuration", n)
	}
	if !s.Lines.Active(n) {
		return nil, fail(http.StatusConflict, "The other member of the cluster uses %s now. Test it there", n)
	}
	switch err := s.Lines.Start(n); {
	case errors.Is(err, linetest.ErrRunning):
		return nil, fail(http.StatusConflict, "A speed test runs already")
	case err != nil:
		return nil, err
	}
	return api.StartSpeedTest202Response{}, nil
}
