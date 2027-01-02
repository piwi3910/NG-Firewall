package server

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// newKeys reports whether next has an API key that old has not, or has differently.
// Taking one away is no harm.
func newKeys(old, next model.Config) bool {
	for _, u := range next.Users {
		was, _ := model.User(old, u.Name)
		if i := slices.IndexFunc(old.Users, func(o api.User) bool { return model.Str(o.Uuid) != "" && model.Str(o.Uuid) == model.Str(u.Uuid) }); i >= 0 {
			was = old.Users[i]
		}
		for _, t := range model.List(u.Tokens) {
			if !slices.ContainsFunc(model.List(was.Tokens), func(o api.Token) bool { o.Uuid, t.Uuid = nil, nil; return reflect.DeepEqual(o, t) }) {
				return true
			}
		}
	}
	return false
}

// within refuses changes of other parts of the configuration than sections.
func within(sections []string, changes []api.Change) error {
	if len(sections) == 0 {
		return nil
	}
	for _, x := range changes {
		if len(x.Path) > 0 && !slices.Contains(sections, x.Path[0]) {
			return fail(http.StatusForbidden, "This API key may only change %s, and not %s", strings.Join(sections, ", "), x.Path[0])
		}
	}
	return nil
}

// keyLimits checks what somebody wants to allow an API key.
func (s *Server) keyLimits(t api.Token) error {
	bad := func(format string, args ...any) error { return fail(http.StatusUnprocessableEntity, format, args...) }
	if !model.UserName(t.Name) {
		return bad("Name the API key with letters, digits, dots and dashes")
	}
	if t.Role != nil && model.RightsOf(t.Role) == 0 {
		return bad("%q is not a role", *t.Role)
	}
	if n := t.RequestsPerMinute; n != nil && (*n < 1 || *n > 100000) {
		return bad("Allow 1 to 100000 requests in a minute")
	}
	if len(model.Str(t.Description)) > 200 {
		return bad("The description is too long")
	}
	// The checks of the configuration know the rest, and say what is wrong.
	c := s.engine.View()
	c.Users = append(slices.Clone(c.Users), api.User{Name: "new-api-key", Tokens: &[]api.Token{t}})
	for _, p := range model.Validate(c) {
		if len(p.Path) > 1 && p.Path[0] == "users" && p.Path[1] == "new-api-key" && !slices.Contains(p.Path, "hash") {
			return bad("%s", p.Message)
		}
	}
	return nil
}

func until(days int) (*string, *time.Time, error) {
	if days < 0 || days > 3650 {
		return nil, nil, fail(http.StatusUnprocessableEntity, "An API key works for 1 to 3650 days")
	}
	if days == 0 {
		return nil, nil, nil
	}
	end := time.Now().UTC().AddDate(0, 0, days).Truncate(time.Second)
	return model.Ptr(end.Format(time.RFC3339)), &end, nil
}

// some leaves out empty lists, which the configuration would show.
func some(l *[]string) *[]string {
	if len(model.List(l)) == 0 {
		return nil
	}
	return l
}

func ifTrue(b *bool) *bool {
	if !model.Bool(b) {
		return nil
	}
	return b
}

func words(s *string) *string {
	if t := strings.TrimSpace(model.Str(s)); t != "" {
		return &t
	}
	return nil
}

func (s *Server) CreateToken(ctx context.Context, r api.CreateTokenRequestObject) (api.CreateTokenResponseObject, error) {
	c, b := from(ctx), r.Body
	c.detail = r.Name + " " + b.Name
	if err := own(c, r.Name); err != nil {
		return nil, err
	}
	stop, expires, err := until(model.Int(b.Days))
	if err != nil {
		return nil, err
	}
	t := api.Token{
		Name: b.Name, Description: words(b.Description), Role: b.Role, Approval: ifTrue(b.Approval), Sections: some(b.Sections), Sources: some(b.Sources),
		RequestsPerMinute: b.RequestsPerMinute, Expires: stop,
	}
	if err := s.keyLimits(t); err != nil {
		return nil, err
	}
	token, err := s.auth.NewToken(r.Name, t)
	return api.CreateToken200JSONResponse{Name: b.Name, Token: token, Expires: expires}, err
}

func (s *Server) UpdateToken(ctx context.Context, r api.UpdateTokenRequestObject) (api.UpdateTokenResponseObject, error) {
	c, b := from(ctx), r.Body
	c.detail = r.Name + " " + r.Token
	if err := own(c, r.Name); err != nil {
		return nil, err
	}
	t := api.Token{
		Name: r.Token, Description: words(b.Description), Role: b.Role, Approval: ifTrue(b.Approval), Sections: some(b.Sections), Sources: some(b.Sources),
		RequestsPerMinute: b.RequestsPerMinute, Disabled: ifTrue(b.Disabled),
	}
	if b.Expires != nil {
		t.Expires = model.Ptr(b.Expires.UTC().Format(time.RFC3339))
	}
	if err := s.keyLimits(t); err != nil {
		return nil, err
	}
	return api.UpdateToken204Response{}, s.auth.LimitToken(r.Name, r.Token, t)
}

func (s *Server) RotateToken(ctx context.Context, r api.RotateTokenRequestObject) (api.RotateTokenResponseObject, error) {
	c, hours := from(ctx), model.Int(r.Body.GraceHours)
	c.detail = r.Name + " " + r.Token
	if err := own(c, r.Name); err != nil {
		return nil, err
	}
	if hours < 0 || hours > 168 {
		return nil, fail(http.StatusUnprocessableEntity, "The old secret can go on working for up to 168 hours")
	}
	token, stop, err := s.auth.RotateToken(r.Name, r.Token, time.Duration(hours)*time.Hour)
	if err != nil {
		return nil, err
	}
	out := api.NewToken{Name: r.Token, Token: token}
	if end, err := time.Parse(time.RFC3339, model.Str(stop)); err == nil {
		out.Expires = &end
	}
	return api.RotateToken200JSONResponse(out), nil
}

func (s *Server) DeleteToken(ctx context.Context, r api.DeleteTokenRequestObject) (api.DeleteTokenResponseObject, error) {
	c := from(ctx)
	c.detail = r.Name + " " + r.Token
	if err := own(c, r.Name); err != nil {
		return nil, err
	}
	return api.DeleteToken204Response{}, s.auth.DeleteToken(r.Name, r.Token)
}

func (s *Server) GetApiStatus(context.Context, api.GetApiStatusRequestObject) (api.GetApiStatusResponseObject, error) {
	c := s.engine.View()
	out := api.ApiStatus{Port: model.ApiPort(c), Zones: model.Ptr(model.ApiZones(c)), Mcp: model.Mcp(c), McpPath: model.Ptr(mcpPath), Sections: []api.ApiSection{}}
	out.Listening, out.Error = s.apiPort.state()
	for _, x := range model.Sections() {
		about, _, _ := strings.Cut(x.About, "\n")
		out.Sections = append(out.Sections, api.ApiSection{Name: x.Name, Word: x.Word, About: &about})
	}
	return api.GetApiStatus200JSONResponse(out), nil
}

// ---- changes without the draft ----

func confirmTime(n *int, normal int) (time.Duration, error) {
	m := normal
	if n != nil {
		m = *n
	}
	if m < 0 || m > 60 {
		return 0, fail(http.StatusUnprocessableEntity, "The time to confirm must be between 0 and 60 minutes")
	}
	return time.Duration(m) * time.Minute, nil
}

func byWhom(user string, token *string) string {
	if t := model.Str(token); t != "" {
		return fmt.Sprintf("%s (API key %s)", user, t)
	}
	return user
}
