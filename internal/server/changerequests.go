package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/assistant"
	"github.com/azrtydxb/Kuvryn-Guard/internal/changes"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// bookError gives an error of the change requests its status.
func bookError(err error) error {
	switch {
	case errors.Is(err, changes.ErrNotFound):
		return fail(http.StatusNotFound, "%s", err)
	case errors.Is(err, changes.ErrDecided), errors.Is(err, changes.ErrMany):
		return fail(http.StatusConflict, "%s", err)
	case errors.Is(err, assistant.ErrOutdated):
		return fail(http.StatusConflict, "The configuration changed since this was asked for, so applying it would do something else. Reject it, and ask for it again")
	}
	return err
}

// commandError is for what somebody can correct in the commands.
func commandError(err error) error {
	var p engine.Problems
	var s *statusError
	if err == nil || errors.As(err, &p) || errors.As(err, &s) || errors.Is(err, engine.ErrPending) || errors.Is(err, engine.ErrNoChanges) || centralStatus(err) != 0 {
		return err
	}
	return fail(http.StatusUnprocessableEntity, "%s", err)
}

// mine reports whether a caller may see a request. A limited key only sees its own, as
// others can hold what it should not learn from, such as the words of another agent.
func mine(c *caller, r api.ChangeRequest) bool {
	return !c.limited() || r.User == c.Name && model.Str(r.Token) == c.Token
}

func (s *Server) request(c *caller, id int) (api.ChangeRequest, error) {
	r, err := s.requests.Get(id)
	if err == nil && !mine(c, r) {
		err = changes.ErrNotFound
	}
	return r, bookError(err)
}

// fresh says whether an open request can still be applied.
func (s *Server) fresh(now model.Config, r api.ChangeRequest) api.ChangeRequest {
	if r.State == api.ChangeRequestStateOpen && !(assistant.Commands{List: r.Commands, Shown: r.Changes}).Fits(now) {
		r.Outdated = model.Ptr(true)
	}
	return r
}

func (s *Server) GetChangeRequests(ctx context.Context, _ api.GetChangeRequestsRequestObject) (api.GetChangeRequestsResponseObject, error) {
	c, now := from(ctx), s.engine.View()
	out := []api.ChangeRequest{}
	for _, r := range s.requests.All() {
		if mine(c, r) {
			out = append(out, s.fresh(now, r))
		}
	}
	return api.GetChangeRequests200JSONResponse(out), nil
}

func (s *Server) GetChangeRequest(ctx context.Context, q api.GetChangeRequestRequestObject) (api.GetChangeRequestResponseObject, error) {
	r, err := s.request(from(ctx), q.Id)
	if err != nil {
		return nil, err
	}
	return api.GetChangeRequest200JSONResponse(s.fresh(s.engine.View(), r)), nil
}

func (s *Server) CreateChangeRequest(ctx context.Context, q api.CreateChangeRequestRequestObject) (api.CreateChangeRequestResponseObject, error) {
	c := from(ctx)
	title := strings.Join(strings.Fields(assistant.Plain(q.Body.Title)), " ")
	reason := strings.TrimSpace(assistant.Plain(model.Str(q.Body.Reason)))
	if title == "" || len(title) > 200 || len(reason) > 4000 {
		return nil, fail(http.StatusUnprocessableEntity, "Give a title of at most 200 characters, and a reason of at most 4000")
	}
	if slices.ContainsFunc(q.Body.Commands, func(s string) bool { return len(s) > 2000 }) {
		return nil, fail(http.StatusUnprocessableEntity, "A command has at most 2000 characters")
	}
	now := s.engine.View()
	does, warnings, touches, err := assistant.Plan(now, q.Body.Commands)
	if err != nil {
		return nil, commandError(err)
	}
	if err := within(c.Sections, does); err != nil {
		return nil, err
	}
	ceiling := c.Ceiling
	if !c.limited() {
		ceiling = c.Rights
	}
	if ceiling&model.Manage == 0 && model.AccessChanged(does) {
		return nil, fail(http.StatusForbidden, "Only an administrator can ask for changes of who gets in")
	}
	r := api.ChangeRequest{Title: title, User: c.Name, Commands: q.Body.Commands, Changes: does, Warnings: warnings}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	if reason != "" {
		r.Reason = &reason
	}
	if c.Token != "" {
		r.Token = &c.Token
	}
	if len(touches) > 0 {
		l := []api.ChangeRequestTouches{}
		for _, t := range touches {
			l = append(l, api.ChangeRequestTouches(t))
		}
		r.Touches = &l
	}
	if r, err = s.requests.Add(r); err != nil {
		return nil, bookError(err)
	}
	c.detail = fmt.Sprintf("%d: %s", r.Id, describe(does))
	events.Publish("change-request", fmt.Sprintf("%d", r.Id), fmt.Sprintf("%s asks for a change of the configuration: %s", byWhom(r.User, r.Token), title))
	return api.CreateChangeRequest200JSONResponse(r), nil
}

func (s *Server) ApplyChangeRequest(ctx context.Context, q api.ApplyChangeRequestRequestObject) (api.ApplyChangeRequestResponseObject, error) {
	c := from(ctx)
	c.detail = fmt.Sprintf("%d", q.Id)
	wait, err := confirmTime(q.Body.ConfirmMinutes, 0)
	if err != nil {
		return nil, err
	}
	var v api.Version
	_, err = s.requests.Decide(q.Id, func(r *api.ChangeRequest) error {
		var err error
		v, err = s.committed(assistant.Commit(ctx, s.engine, assistant.Commands{List: r.Commands, Shown: r.Changes}, c.Name,
			fmt.Sprintf("Change request %d of %s: %s", r.Id, byWhom(r.User, r.Token), r.Title), wait, s.allGuards(ctx)))
		c.detail = fmt.Sprintf("%d: %s", q.Id, c.detail)
		r.State, r.DecidedBy, r.Version = api.ChangeRequestStateApplied, &c.Name, &v.Version
		return err
	})
	if err != nil {
		return nil, bookError(err)
	}
	return api.ApplyChangeRequest200JSONResponse(v), nil
}

// allGuards is guards as one.
func (s *Server) allGuards(ctx context.Context) engine.Guard {
	return func(old, next model.Config) error {
		for _, g := range s.guards(ctx) {
			if err := g(old, next); err != nil {
				return err
			}
		}
		return nil
	}
}

func (s *Server) RejectChangeRequest(ctx context.Context, q api.RejectChangeRequestRequestObject) (api.RejectChangeRequestResponseObject, error) {
	c := from(ctx)
	c.detail = fmt.Sprintf("%d", q.Id)
	answer := strings.TrimSpace(assistant.Plain(model.Str(q.Body.Reason)))
	if len(answer) > 1000 {
		return nil, fail(http.StatusUnprocessableEntity, "The reason is too long")
	}
	asked, err := s.request(c, q.Id)
	if err != nil {
		return nil, err
	}
	own := asked.User == c.Name && model.Str(asked.Token) == c.Token
	if c.Token != "" && !own {
		return nil, fail(http.StatusForbidden, "An API key can only withdraw its own change requests")
	}
	r, err := s.requests.Decide(q.Id, func(r *api.ChangeRequest) error {
		r.State, r.DecidedBy = api.ChangeRequestStateRejected, &c.Name
		if own {
			r.State = api.ChangeRequestStateWithdrawn
		}
		if answer != "" {
			r.Answer = &answer
		}
		return nil
	})
	return api.RejectChangeRequest200JSONResponse(r), bookError(err)
}

func (s *Server) CommitChange(ctx context.Context, q api.CommitChangeRequestObject) (api.CommitChangeResponseObject, error) {
	c := from(ctx)
	wait, err := confirmTime(q.Body.ConfirmMinutes, 5)
	if err != nil {
		return nil, err
	}
	comment := strings.TrimSpace(assistant.Plain(model.Str(q.Body.Comment)))
	if len(comment) > 500 {
		return nil, fail(http.StatusUnprocessableEntity, "The comment is too long")
	}
	if c.Token != "" {
		comment = strings.TrimSpace("API key " + c.Token + ": " + comment)
	}
	v, err := s.committed(assistant.Commit(ctx, s.engine, assistant.Commands{List: q.Body.Commands}, c.Name, comment, wait, s.allGuards(ctx)))
	return api.CommitChange200JSONResponse(v), commandError(err)
}
