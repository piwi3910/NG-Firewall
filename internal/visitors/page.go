package visitors

import (
	"cmp"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/netutil"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/page"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

//go:embed page.html
var pageText string

var pageTemplate = template.Must(page.New("page").Parse(pageText))

var errRefused = syscall.ECONNREFUSED

const (
	startCookie    = "__Host-ngfw-start"
	flowCookie     = "__Host-ngfw-flow"
	enrolCookie    = "__Host-ngfw-enrol"
	signIn         = model.VisitorPath + "sign-in"
	maxForm        = 8 << 10
	maxAnswer      = 256 << 10 // of a SAML service
	maxConnections = 1000
)

// server opens the port for the proxy while it is needed.
type server struct {
	m    *Manager
	srv  *http.Server
	next time.Time // when a port that was busy is tried again
}

func (p *server) stop() {
	if p.srv != nil {
		_ = p.srv.Close()
		p.srv = nil
	}
}

func (p *server) keep(ctx context.Context, on bool) {
	if !on {
		p.stop()
		return
	}
	if p.srv != nil || time.Now().Before(p.next) {
		return
	}
	l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(model.VisitorPort))
	if err != nil {
		p.next = time.Now().Add(30 * time.Second)
		slog.Error("visitors cannot sign in", "error", err)
		return
	}
	p.srv = &http.Server{
		Handler: p.m.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10, BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	go func(s *http.Server) { _ = s.Serve(netutil.LimitListener(l, maxConnections)) }(p.srv)
}

// target is where a visitor wants to go.
type target struct {
	Host  string // with the port, if it is not the usual one
	To    string // path and query
	For   string // render.VisitorService of the published service
	State string // see code
}

// view is what the page shows.
type view struct {
	target
	Title, Error string
	User         string // who is signed in
	Refused      bool   // but may not go there
	Name         string
	NeedCode     bool
	Services     []option
	Note         string // why a second factor is needed
	Secret       string // for an authenticator app
	QR           template.URL
	Codes        []string // recovery codes
	Next         string   // where to go after these
	Account      bool     // show what the visitor can change
	Done         string
	Query        string // the target, for links
}

type option struct{ Label, Link string }

func (t target) query() string {
	q := url.Values{}
	for k, v := range map[string]string{"host": t.Host, "to": t.To, "for": t.For, "state": t.State} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return q.Encode()
}

// inside returns a path on the same host, whatever somebody put in a link.
func inside(to string) string {
	u, err := url.Parse(to)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") ||
		strings.ContainsAny(to, "\\\r\n\t") || strings.HasPrefix(u.Path, model.VisitorPath) {
		return "/"
	}
	return to
}

func hostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}

// known reports whether host is the name and port of a server that visitors sign
// in for. One that answers to any name does not count: a session would then go
// to whatever name somebody puts in a link.
func known(c model.Config, host string) bool {
	port := "443"
	if _, p, err := net.SplitHostPort(host); err == nil {
		port = p
	}
	for _, s := range model.ForVisitors(c) {
		if len(model.List(s.HostNames)) > 0 && model.Answers(s, hostName(host)) && strconv.Itoa(s.Port) == port {
			return true
		}
	}
	return false
}

func cookie(name, value string, expires time.Time) *http.Cookie {
	k := &http.Cookie{Name: name, Value: value, Path: "/", Expires: expires, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
	if value == "" {
		k.MaxAge = -1
	}
	return k
}

func cookieOf(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func address(r *http.Request) string { return r.Header.Get(render.VisitorAddress) }

// visit is one request.
type visit struct {
	m *Manager
	c model.Config
	w http.ResponseWriter
	r *http.Request
	// at is the name where people sign in, which is this host unless all sign
	// in at one place, or on the SSL VPN portal.
	at string
}

// Handler answers what the proxy passes on: the paths below model.VisitorPath.
func (m *Manager) Handler() http.Handler {
	mux := http.NewServeMux()
	on := func(pattern string, f func(*visit)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Cache-Control", "no-store")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			// Browsers also ask this for where the answer to a form leads.
			h.Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'")
			v := &visit{m: m, c: m.config(), w: w, r: r}
			shared := false
			v.at, shared = model.SignInAt(v.c, strings.ToLower(r.Host))
			if shared && hostName(r.Host) != hostName(v.at) && !known(v.c, r.Host) {
				http.NotFound(w, r)
				return
			}
			f(v)
		})
	}
	// Only the page itself may send forms here. A SAML service is another site,
	// and what it sends is signed and belongs to a cookie.
	own := http.NewCrossOriginProtection()
	form := func(f func(*visit)) func(*visit) {
		return func(v *visit) {
			if own.Check(v.r) != nil {
				http.Error(v.w, "This form was sent from another site.", http.StatusForbidden)
				return
			}
			v.r.Body = http.MaxBytesReader(v.w, v.r.Body, maxForm)
			f(v)
		}
	}
	on("GET "+model.VisitorPath+"{$}", (*visit).home)
	on("GET "+signIn, (*visit).ask)
	on("POST "+signIn, form((*visit).password))
	on("POST "+model.VisitorPath+"sign-out", form((*visit).out))
	on("POST "+model.VisitorPath+"second-factor", form((*visit).enrol))
	on("GET "+model.VisitorPath+"account", (*visit).account)
	on("POST "+model.VisitorPath+"account", form((*visit).change))
	on("GET "+model.VisitorPath+"enter", (*visit).enter)
	on("GET "+signIn+"/{service}/start", (*visit).start)
	on("GET "+signIn+"/{service}/callback", (*visit).finish)
	on("POST "+signIn+"/{service}/acs", func(v *visit) {
		v.r.Body = http.MaxBytesReader(v.w, v.r.Body, maxAnswer)
		v.finish()
	})
	on("GET "+signIn+"/{service}/metadata", (*visit).metadata)
	return mux
}

func (v *visit) here() bool { return strings.EqualFold(v.at, v.r.Host) }

func (v *visit) redirect(to string) { http.Redirect(v.w, v.r, to, http.StatusSeeOther) }

func (v *visit) show(status int, x view) {
	v.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	v.w.WriteHeader(status)
	x.Query = x.query()
	for _, o := range v.m.Auth.Options() {
		x.Services = append(x.Services, option{o.Label, signIn + "/" + url.PathEscape(o.Name) + "/start?" + x.Query})
	}
	x.Title = cmp.Or(hostName(x.Host), hostName(v.r.Host))
	if err := pageTemplate.Execute(v.w, x); err != nil {
		slog.Debug("the sign-in page was not sent", "error", err)
	}
}

func (v *visit) who() (auth.Caller, []string, bool) {
	return v.m.find(cookieOf(v.r, render.VisitorCookie))
}

// home says who is signed in.
func (v *visit) home() {
	who, _, ok := v.who()
	if !ok {
		v.redirect(signIn + "?to=/")
		return
	}
	v.show(http.StatusOK, view{User: who.Name})
}

func (v *visit) target(q url.Values) (target, bool) {
	t := target{Host: q.Get("host"), To: inside(q.Get("to")), For: q.Get("for"), State: q.Get("state")}
	// A link must not lead visitors elsewhere, nor bring them a session there.
	if t.Host == "" || strings.EqualFold(t.Host, v.r.Host) {
		return t, true
	}
	place, shared := model.SignInAt(v.c, strings.ToLower(t.Host))
	return t, shared && strings.EqualFold(place, v.at) && known(v.c, t.Host) && t.State != ""
}

// ask shows the page, or sends the visitor on if that is not needed.
func (v *visit) ask() {
	t, ok := v.target(v.r.URL.Query())
	if !ok {
		http.Error(v.w, "This address is not of a server behind this firewall.", http.StatusBadRequest)
		return
	}
	if !v.here() {
		state := cookieOf(v.r, startCookie)
		if state == "" {
			state = rand.Text()
			http.SetCookie(v.w, cookie(startCookie, state, time.Now().Add(time.Hour)))
		}
		t.Host, t.State = v.r.Host, digest(state)
		v.redirect("https://" + v.at + signIn + "?" + t.query())
		return
	}
	if token := cookieOf(v.r, render.VisitorCookie); token != "" {
		if who, groups, ok := v.m.find(token); ok && v.lacks(t, who) {
			v.show(http.StatusOK, view{target: t, Name: who.Name, Note: "This page needs a second factor. Sign in again to set it up."})
			return
		} else if ok {
			v.arrive(t, token, who, groups)
			return
		}
	}
	v.show(http.StatusOK, view{target: t})
}

// arrive sends somebody who is signed in to the server.
func (v *visit) arrive(t target, token string, who auth.Caller, groups []string) {
	for _, s := range model.ForVisitors(v.c) {
		if render.VisitorService(s.Name) == t.For && !may(v.c, s, who, groups) {
			v.show(http.StatusForbidden, view{target: t, User: who.Name, Refused: true})
			return
		}
	}
	// If the proxy does not know the visitor, it would send them back here.
	if err := v.m.refresh(v.r.Context()); err != nil {
		slog.Error("the proxy does not know which visitors signed in", "error", err)
		v.show(http.StatusServiceUnavailable, view{target: t, Error: "The firewall cannot let you in right now. Try again in a moment."})
		return
	}
	if t.Host == "" || strings.EqualFold(t.Host, v.r.Host) {
		v.redirect(t.To)
		return
	}
	c := rand.Text()
	v.m.mu.Lock()
	v.m.codes[digest(c)] = code{token: token, host: strings.ToLower(t.Host), state: t.State, expires: time.Now().Add(codeTime)}
	v.m.mu.Unlock()
	v.redirect("https://" + t.Host + model.VisitorPath + "enter?" + url.Values{"code": {c}, "to": {t.To}}.Encode())
}

// enter takes the visitor over from the name where they signed in.
func (v *visit) enter() {
	q := v.r.URL.Query()
	k := digest(q.Get("code"))
	v.m.mu.Lock()
	c, ok := v.m.codes[k]
	delete(v.m.codes, k)
	v.m.mu.Unlock()
	if !ok || time.Now().After(c.expires) || c.host != strings.ToLower(v.r.Host) || c.state != digest(cookieOf(v.r, startCookie)) {
		// Somebody may have used the button to go back.
		v.redirect(inside(q.Get("to")))
		return
	}
	who, _, ok := v.m.find(c.token)
	if !ok {
		v.redirect(inside(q.Get("to")))
		return
	}
	http.SetCookie(v.w, cookie(startCookie, "", time.Time{}))
	http.SetCookie(v.w, cookie(render.VisitorCookie, c.token, who.Expires))
	v.redirect(inside(q.Get("to")))
}

// lacks reports whether somebody needs a second factor first to go to t.
func (v *visit) lacks(t target, who auth.Caller) bool {
	return slices.ContainsFunc(model.ForVisitors(v.c), func(s api.PublishedService) bool {
		return render.VisitorService(s.Name) == t.For && lacks(v.c, s, who)
	})
}

// begin starts the session of a visitor who proved who they are. Somebody who
// has to set up a second factor first gets a page for that, and errEnrol.
func (v *visit) begin(t target, l auth.Login) error {
	p := v.m.Auth.Prove(l)
	who, ok := p.Caller(v.c)
	if !ok {
		return auth.ErrDisabled
	}
	lacks := v.lacks(t, who)
	if lacks && !model.EntersPortal(v.c, api.PublishedService{Name: model.PortalService}, who.Name, p.Groups()) {
		return errNotYours // before they set up something that is of no use to them
	}
	if who.NeedsTwoFactor || lacks {
		return v.askEnrol(t, l)
	}
	token, err := v.open(p, who)
	if err != nil {
		return err
	}
	v.arrive(t, token, who, l.Groups)
	return nil
}

// open starts a session in this browser.
func (v *visit) open(p auth.Proof, who auth.Caller) (string, error) {
	token := rand.Text() + rand.Text()
	if err := v.m.add(token, address(v.r), p); err != nil {
		return "", err
	}
	// A new sign-in replaces the one before.
	if old := cookieOf(v.r, render.VisitorCookie); old != "" {
		v.m.mu.Lock()
		delete(v.m.sessions, digest(old))
		v.m.mu.Unlock()
	}
	http.SetCookie(v.w, cookie(render.VisitorCookie, token, who.Expires))
	return token, nil
}

func (v *visit) log(t target, user string, err error) {
	v.m.Log(user, address(v.r), cmp.Or(t.Host, v.r.Host), err)
}

func sentence(err error) string {
	s := err.Error()
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

func (v *visit) password() {
	if err := v.r.ParseForm(); err != nil {
		http.Error(v.w, "The form cannot be read.", http.StatusBadRequest)
		return
	}
	f := v.r.PostForm
	t, ok := v.target(f)
	if !ok || !v.here() {
		http.Error(v.w, "This address is not of a server behind this firewall.", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(f.Get("user"))
	select {
	case v.m.checks <- struct{}{}:
	case <-v.r.Context().Done():
		return
	}
	l, err := v.m.Auth.Check(address(v.r), name, f.Get("password"), strings.TrimSpace(f.Get("code")))
	<-v.m.checks
	if errors.Is(err, auth.ErrCodeNeeded) {
		v.show(http.StatusOK, view{target: t, Name: name, NeedCode: true})
		return
	}
	if err == nil {
		name = l.User
		if err = v.begin(t, l); err == nil {
			v.log(t, name, nil)
			return
		} else if errors.Is(err, errEnrol) {
			return
		}
	}
	// An unknown name can be a password typed in the wrong place.
	said := name
	if _, ok := model.User(v.c, name); !ok && l.Provider == "" {
		said = "unknown"
	}
	v.log(t, said, err)
	v.show(http.StatusUnprocessableEntity, view{target: t, Name: name, Error: sentence(err)})
}

func (v *visit) out() {
	if err := v.m.leave(v.r.Context(), cookieOf(v.r, render.VisitorCookie)); err != nil {
		slog.Error("a visitor cannot sign out", "error", err)
		v.show(http.StatusServiceUnavailable, view{Error: "The firewall cannot sign you out right now. Try again in a moment."})
		return
	}
	http.SetCookie(v.w, cookie(render.VisitorCookie, "", time.Time{}))
	v.redirect(signIn + "?to=/")
}

// ---- outside services ----

func (v *visit) place() auth.Place {
	return auth.Place{Prefix: "https://" + strings.ToLower(v.at) + signIn + "/", Visitor: true}
}

// Texts for the codes of auth.Refused.
var refusals = map[string]string{
	"expired":     "This sign-in took too long, or began in another browser. Try again.",
	"unreachable": "The sign-in service does not answer. Try again in a moment.",
	"no-email":    "The sign-in service did not say which mail address is yours.",
	"not-allowed": "This account may not sign in here. Ask whoever runs this server.",
}

func (v *visit) refused(t target, service, user string, err error) {
	slog.Warn("the sign-in of a visitor through an outside service failed", "service", service, "error", err)
	v.log(t, cmp.Or(user, "unknown"), err)
	text := "The sign-in did not work. Try again."
	var r *auth.Refused
	if errors.As(err, &r) && refusals[r.Code] != "" {
		text = refusals[r.Code]
	} else if errors.Is(err, auth.ErrBlocked) {
		text = sentence(err)
	}
	v.show(http.StatusForbidden, view{target: t, Error: text})
}

func (v *visit) start() {
	t, ok := v.target(v.r.URL.Query())
	if !ok || !v.here() {
		http.Error(v.w, "This address is not of a server behind this firewall.", http.StatusBadRequest)
		return
	}
	name := v.r.PathValue("service")
	back, _ := json.Marshal(t)
	to, value, isSAML, err := v.m.Auth.StartAt(v.r.Context(), v.place(), name, string(back))
	if errors.Is(err, auth.ErrNoProvider) {
		http.NotFound(v.w, v.r)
		return
	}
	if err != nil {
		v.refused(t, name, "", err)
		return
	}
	k := cookie(flowCookie, value, time.Now().Add(10*time.Minute))
	if isSAML {
		k.SameSite = http.SameSiteNoneMode // the service answers with a form from its own site
	}
	http.SetCookie(v.w, k)
	v.redirect(to)
}

func (v *visit) finish() {
	name := v.r.PathValue("service")
	l, back, err := v.m.Auth.Finish(v.r, v.place(), name, cookieOf(v.r, flowCookie))
	t := target{To: "/"}
	_ = json.Unmarshal([]byte(back), &t)
	http.SetCookie(v.w, cookie(flowCookie, "", time.Time{}))
	if err == nil {
		if err = v.begin(t, l); err == nil {
			v.log(t, l.User, nil)
			return
		} else if errors.Is(err, errEnrol) {
			return
		}
	}
	v.refused(t, name, l.User, err)
}

func (v *visit) metadata() {
	d, err := v.m.Auth.SamlMetadataAt(v.place(), v.r.PathValue("service"))
	if err != nil {
		http.NotFound(v.w, v.r)
		return
	}
	b, err := xml.MarshalIndent(d, "", "  ")
	if err != nil {
		http.Error(v.w, "The metadata cannot be written.", http.StatusInternalServerError)
		return
	}
	v.w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = v.w.Write(b)
}
