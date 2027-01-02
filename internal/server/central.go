package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/central"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Headers with which a central server says for whom it asks. They only count on
// the connection to that server.
const (
	userHeader   = "Ngfw-Central-User"
	rightsHeader = "Ngfw-Central-Rights"
	tokenHeader  = "Ngfw-Central-Token" // which API token the user came with, if any
	firewallAPI  = "/api/v1/central/firewalls/{name}/api/"
)

// managed refuses changes of what a central server insists on.
func (s *Server) managed(old, next model.Config) error {
	if s.Central == nil {
		return nil
	}
	return s.Central.Guard(old, next)
}

func (s *Server) guards(ctx context.Context) []engine.Guard {
	return []engine.Guard{watch(ctx), s.managed}
}

func centralStatus(err error) int {
	var m *central.Managed
	switch {
	case errors.As(err, &m), errors.Is(err, central.ErrNotServer):
		return http.StatusConflict
	case errors.Is(err, central.ErrUnknown):
		return http.StatusNotFound
	case errors.Is(err, central.ErrOffline):
		return http.StatusBadGateway
	}
	return 0
}

// passOn sends a request to the API of a managed firewall.
func (s *Server) passOn(w http.ResponseWriter, r *http.Request) {
	c := from(r.Context())
	name := r.PathValue("name")
	var to http.RoundTripper
	var err error
	switch {
	case !c.signedIn:
		err = c.refusal()
	case c.NeedsTwoFactor:
		err = fail(http.StatusForbidden, "Set up your second factor first")
	case c.Rights == 0:
		err = fail(http.StatusForbidden, "Your role does not allow this")
	case c.request.Header.Get("Upgrade") != "":
		// A terminal for another firewall runs here, where the session is.
		err = fail(http.StatusForbidden, "Open the terminal on this firewall, and name the other one there")
	default:
		to, err = s.Central.Transport(name)
	}
	if err != nil {
		writeError(w, err)
		return
	}
	prefix := strings.Replace(firewallAPI, "{name}", url.PathEscape(name), 1)
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), prefix)
	target, perr := url.Parse("https://firewall/api/v1/" + rest)
	if !ok || perr != nil {
		writeError(w, fail(http.StatusNotFound, "There is no such address in the API"))
		return
	}
	target.RawQuery = r.URL.RawQuery
	p := &httputil.ReverseProxy{
		Transport: to,
		ErrorLog:  slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL, p.Out.Host = target, "firewall"
			p.Out.Header.Del("Authorization")
			p.Out.Header.Del("Cookie")
			for _, h := range []string{userHeader, rightsHeader, tokenHeader} {
				p.Out.Header.Del(nextHeader(h)) // from the browser, so worth nothing
			}
			p.Out.Header.Set(userHeader, c.Name)
			rights := c.Rights
			if c.limited() {
				// The limits do not go along, so the other firewall must not let it change anything.
				rights &^= model.Configure | model.Propose
			}
			p.Out.Header.Set(rightsHeader, strconv.Itoa(int(rights)))
			p.Out.Header.Set(tokenHeader, c.Token)
		},
		ModifyResponse: func(a *http.Response) error {
			a.Header.Del("Set-Cookie")
			a.Header.Del("Content-Security-Policy") // ours, above
			// The page must not take this for the end of its own session.
			if a.StatusCode == http.StatusUnauthorized {
				a.StatusCode = http.StatusForbidden
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, fail(http.StatusBadGateway, "The firewall %s does not answer: %v", name, err))
		},
	}
	if r.Method != http.MethodGet {
		c.detail = name + ": " + r.Method + " /" + rest
		s.record(c, "Change a managed firewall", nil)
	}
	// The answer comes from the address of this firewall. If somebody broke into
	// the other one, it must not be able to run a script here.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
	p.ServeHTTP(w, r)
}

// nextHeader is the header that a central server with the next name of the product
// sends instead of h. An earlier server passes on what the browser sent there, so
// it only counts without h.
func nextHeader(h string) string { return "Kuvryn-Guard-" + strings.TrimPrefix(h, "Ngfw-") }

// CentralHandler answers requests that come through the central server.
func (s *Server) CentralHandler() http.Handler {
	routes := s.routes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := &caller{signedIn: true, addr: "central server"}
		get := r.Header.Get
		if get(rightsHeader) == "" {
			get = func(h string) string { return r.Header.Get(nextHeader(h)) }
		}
		n, _ := strconv.Atoi(get(rightsHeader))
		// The brackets keep this apart from users of this firewall.
		c.Name = get(userHeader) + " (central)"
		c.Token = get(tokenHeader)
		if model.Rights(n)&model.Operate != 0 {
			n |= int(model.Propose | model.Configure) // from a server that does not know these
		}
		c.Rights = model.Rights(n) & s.Central.Rights()
		r = r.WithContext(context.WithValue(r.Context(), callerKey{}, c))
		c.request = r
		routes.ServeHTTP(w, r)
	})
}

func (s *Server) GetCentralStatus(context.Context, api.GetCentralStatusRequestObject) (api.GetCentralStatusResponseObject, error) {
	return api.GetCentralStatus200JSONResponse(s.Central.Status()), nil
}

func (s *Server) InviteFirewall(ctx context.Context, r api.InviteFirewallRequestObject) (api.InviteFirewallResponseObject, error) {
	from(ctx).detail = r.Body.Name
	if !model.ObjectName(r.Body.Name) {
		return nil, fail(http.StatusUnprocessableEntity, "Name the firewall with up to 31 letters, digits, dashes and underscores, starting with a letter")
	}
	c, err := s.Central.Invite(ctx, r.Body.Name)
	return api.InviteFirewall200JSONResponse(c), err
}

func (s *Server) JoinCentral(ctx context.Context, r api.JoinCentralRequestObject) (api.JoinCentralResponseObject, error) {
	return api.JoinCentral204Response{}, unprocessable(s.Central.Join(ctx, from(ctx).Name, r.Body.Code))
}

func (s *Server) LeaveCentral(ctx context.Context, _ api.LeaveCentralRequestObject) (api.LeaveCentralResponseObject, error) {
	return api.LeaveCentral204Response{}, unprocessable(s.Central.Leave(ctx, from(ctx).Name))
}

// unprocessable passes on what went wrong, unless it is known already.
func unprocessable(err error) error {
	var p engine.Problems
	if err == nil || errors.As(err, &p) || errors.Is(err, engine.ErrPending) {
		return err
	}
	return fail(http.StatusUnprocessableEntity, "%s", err)
}

func (s *Server) PreviewCentral(ctx context.Context, _ api.PreviewCentralRequestObject) (api.PreviewCentralResponseObject, error) {
	p, err := s.Central.Preview(ctx)
	return api.PreviewCentral200JSONResponse(p), err
}
