// Package server answers the Kuvryn Guard API and serves the web interface.
package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway"
	"github.com/azrtydxb/Kuvryn-Guard/internal/alert"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/assistant"
	"github.com/azrtydxb/Kuvryn-Guard/internal/audit"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/catalog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/central"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/changes"
	clocks "github.com/azrtydxb/Kuvryn-Guard/internal/clock"
	"github.com/azrtydxb/Kuvryn-Guard/internal/cluster"
	"github.com/azrtydxb/Kuvryn-Guard/internal/controllers"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ddns"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decoy"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/discover"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsfilter"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/forward"
	"github.com/azrtydxb/Kuvryn-Guard/internal/guests"
	hw "github.com/azrtydxb/Kuvryn-Guard/internal/hardware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/incident"
	"github.com/azrtydxb/Kuvryn-Guard/internal/inuse"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ips"
	"github.com/azrtydxb/Kuvryn-Guard/internal/kube"
	"github.com/azrtydxb/Kuvryn-Guard/internal/linetest"
	"github.com/azrtydxb/Kuvryn-Guard/internal/malware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/mobile"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/monitor"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/offsite"
	"github.com/azrtydxb/Kuvryn-Guard/internal/platform"
	portal "github.com/azrtydxb/Kuvryn-Guard/internal/portal/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/quarantine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/radius"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
	"github.com/azrtydxb/Kuvryn-Guard/internal/sdwan"
	"github.com/azrtydxb/Kuvryn-Guard/internal/telemetry"
	"github.com/azrtydxb/Kuvryn-Guard/internal/threats"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
	"github.com/azrtydxb/Kuvryn-Guard/internal/update"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ups"
	"github.com/azrtydxb/Kuvryn-Guard/internal/visitors"
	"github.com/azrtydxb/Kuvryn-Guard/internal/vpn"
	"github.com/azrtydxb/Kuvryn-Guard/internal/watchdog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

const (
	maxBody = 16 << 20
	// For who cannot change the configuration. The largest is the answer of a SAML service.
	maxSmall = 256 << 10
)

// Server implements the API.
type Server struct {
	// BootFiles is the directory of the TFTP server.
	BootFiles string
	uploads   sync.Mutex // one file at a time

	engine  *engine.Engine
	certs   *certs.Manager
	auth    *auth.Auth
	audit   *audit.Log
	web     fs.FS
	version string
	// Dir has the certificates that the firewall made for itself.
	Dir string
	// inUse asks the networks which addresses devices have.
	inUse *inuse.Asker
	// volumes has the data of containers and virtual machines.
	volumes string
	// requests are the changes that wait for approval.
	requests *changes.Book
	apiOnly  apiOnly
	// VPN tells the state of the tunnels.
	VPN *vpn.Monitor
	// Monitors gives the results of the monitors.
	Monitors *monitor.Manager
	// Watchdog repairs what stopped working.
	Watchdog  *watchdog.Manager
	assistant *assistant.Manager
	// Sdwan measures the internet lines and chooses between them.
	Sdwan *sdwan.Manager
	// Acceleration knows the proxy for connections to other sites.
	Acceleration *accelerate.Manager
	// CarrierProblems tells why interfaces such as DS-Lite do not work.
	CarrierProblems func() map[string]string
	// Central follows a central server, or is one.
	Central *central.Manager
	// Cluster works with a second firewall.
	Cluster *cluster.Manager
	// Bastion lets users reach servers with SSH.
	Bastion *broker.Broker
	// Radius knows who joined the network through the RADIUS server.
	Radius *radius.Manager
	// Traffic is the log of decisions and alerts.
	Traffic      *traffic.Log
	threatCenter threatCenter
	// Reports counts all traffic for reports.
	Reports *Reports
	// Cut ends open connections and returns them, and Refuse keeps them from
	// going on. Without a kernel to ask they do nothing.
	Cut    func(ctx context.Context, match func(diag.Tracked) bool) ([]diag.Tracked, error)
	Refuse func(ctx context.Context, l []diag.Tracked) error
	// Discovery finds the devices on the inside networks.
	Discovery *discover.Manager
	// Controllers works with switches and access points.
	Controllers *controllers.Manager
	// Usage remembers how much each policy is used.
	Usage *review.Usage
	// Past remembers measurements for graphs.
	Past *Past
	// Incidents puts together what goes wrong.
	Incidents *incident.Manager
	// Kube knows the services in Kubernetes clusters.
	Kube *kube.Manager
	// Hardware watches the machine itself.
	Hardware *hw.Monitor
	// Offsite stores copies of the configuration elsewhere.
	Offsite *offsite.Manager
	// Lines measures the internet connections.
	Lines *linetest.Manager
	// Catalog keeps the app catalogue up to date.
	Catalog *catalog.Source
	// Helm is the program that reads Helm charts.
	Helm string
	// Platform runs the modules and containers.
	Platform *platform.Manager
	// Storage has the disks that are on a NAS.
	Storage StorageProfiles
	// Workloads backs up containers and virtual machines.
	Workloads *platform.Backups
	// Updates brings new versions of the software.
	Updates *update.Manager
	// Ips feeds the intrusion prevention engines.
	Ips *ips.Manager
	// AiGateway gives the AI gateway its settings and shows its screens.
	AiGateway *aigateway.Manager
	// DnsFilter gives the DNS filter its settings and shows its screens.
	DnsFilter *dnsfilter.Manager
	// Mobile runs the 4G and 5G connections.
	Mobile *mobile.Manager
	// Ups watches the battery backup.
	Ups *ups.Manager
	// Clock reads time sources and knows how the clock is doing.
	Clock *clocks.Manager
	// Decryption knows the authority and the proxy that decrypts.
	Decryption *decrypt.Manager
	// Forward knows the proxy that devices can be set to use.
	Forward *forward.Manager
	// Scanner is the engine that looks for malware.
	Scanner   *malware.Engine
	telemetry *telemetry.Manager
	// Websites keeps the lists of web filters.
	Websites *websites.Manager
	// Threats keeps what threat blocking stopped.
	Threats *threats.Manager
	// WebFirewall knows what happens to requests for published services.
	WebFirewall *webfirewall.Manager
	// Keywords knows the words that policies put in the log.
	Keywords *Keywords
	// Guests lets guest devices through that signed in.
	Guests *guests.Manager
	// Visitors asks people to sign in before they reach published servers.
	Visitors *visitors.Manager
	// Portal decides what users open on the SSL VPN portal.
	Portal *portal.Broker
	// Quarantine cuts off devices that attack others.
	Quarantine *quarantine.Manager
	// Honeypot remembers who connected to the decoys.
	Honeypot *decoy.Manager
	// Power restarts or stops the machine. Nil where that is not ours to do.
	Power func(verb string) error
	// OnSetup runs when a setup code may be needed or no longer needed.
	OnSetup func()
	// FastPath says whether the rules use the kernel flow table.
	FastPath bool
	network  network
	// terminals counts the open ones.
	terminals atomic.Int32
	desks     *desks
	// Changelog is the file that says what is new, if there is one.
	Changelog string
	// Modules is the directory with the lists of changes of our own modules.
	Modules string
}

// New creates a server that serves web. The audit record goes next to
// usersPath, which is where earlier versions kept users.
func New(e *engine.Engine, m *certs.Manager, usersPath, version string, web fs.FS) (*Server, error) {
	if err := takeOver(e, usersPath); err != nil {
		return nil, err
	}
	s := &Server{
		engine: e, certs: m, auth: auth.New(e), audit: audit.New(filepath.Join(filepath.Dir(usersPath), "audit.jsonl")),
		inUse: inuse.New(), volumes: render.VolumesDir, requests: changes.Open(filepath.Join(filepath.Dir(usersPath), "change-requests.json")),
		desks: newDesks(filepath.Dir(usersPath)),
		web:   web, version: version, VPN: &vpn.Monitor{Vici: "/run/charon.vici"}, OnSetup: func() {}, Hardware: hw.New(false),
	}
	s.UseControllers(controllers.New(filepath.Join(filepath.Dir(usersPath), "controllers.json")))
	s.UseDiscovery(discover.New(filepath.Join(filepath.Dir(usersPath), "devices.json")))
	e.OnReturn = func(v int) {
		s.audit.Add(api.AuditEntry{User: "system", Action: "Return to the previous version", Detail: model.Ptr(fmt.Sprintf("version %d, the commit was not confirmed in time", v)), Ok: true})
		s.auth.Sweep()
	}
	s.auth.KeepKeys(filepath.Join(filepath.Dir(usersPath), "api-keys.json"))
	s.auth.OnBlocked = func(addr string) {
		events.Publish("sign-in", addr, "Repeated failed sign-ins from "+addr+". It has to wait before it can try again")
		if s.Quarantine != nil {
			s.Quarantine.Failed(addr)
		}
	}
	s.network.ddns = ddns.New(filepath.Join(filepath.Dir(usersPath), "ddns.json"))
	s.network.alerts = alert.New()
	s.network.alerts.Keep(filepath.Join(filepath.Dir(usersPath), "alerts.json"))
	s.network.devices = diag.NewDevices()
	return s, nil
}

// Auth checks passwords for other services, such as the VPN.
func (s *Server) Auth() *auth.Auth { return s.auth }

// Audit is the record of who did what.
func (s *Server) Audit() *audit.Log { return s.audit }

type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

func fail(code int, format string, args ...any) error {
	return &statusError{code, fmt.Sprintf(format, args...)}
}

// SetupCode returns the code for the first sign-in, or nothing when done.
func (s *Server) SetupCode() string { return s.auth.SetupCode() }

func writeError(w http.ResponseWriter, err error) {
	body := api.Error{Message: sentence(err.Error())}
	code := http.StatusInternalServerError
	var se *statusError
	var problems engine.Problems
	var tooBig *http.MaxBytesError
	var vpnError *engine.VPNError
	known, isAuth := auth.HTTPStatus(err)
	if errors.Is(err, auth.ErrCodeNeeded) {
		body.Reason = model.Ptr(api.ErrorReasonCodeNeeded)
	}
	switch {
	case isAuth:
		code = known
	case assistantStatus(err) != 0:
		code = assistantStatus(err)
	case centralStatus(err) != 0:
		code = centralStatus(err)
	case errors.As(err, &se):
		code = se.code
	case errors.As(err, &problems):
		code, body.Problems = http.StatusUnprocessableEntity, (*[]api.Problem)(&problems)
	case errors.Is(err, engine.ErrConflict), errors.Is(err, engine.ErrPending), errors.Is(err, engine.ErrNotPending),
		errors.Is(err, engine.ErrNoChanges), errors.Is(err, objects.ErrNotDynamic), errors.Is(err, certs.ErrUploaded):
		code = http.StatusConflict
	case errors.As(err, &vpnError):
		code = http.StatusUnprocessableEntity
	case errors.Is(err, engine.ErrNoVersion), errors.Is(err, engine.ErrNoVPN), errors.Is(err, objects.ErrNotFound), errors.Is(err, broker.ErrNotFound), errors.Is(err, certs.ErrNotFound):
		code = http.StatusNotFound
	case errors.As(err, &tooBig):
		code = http.StatusRequestEntityTooLarge
	default:
		slog.Error("request failed", "error", err)
	}
	w.Header().Set("Content-Type", "application/json")
	if code == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "5")
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// routes answers the API for a caller that is known.
func (s *Server) routes() http.Handler {
	strict := api.NewStrictHandlerWithOptions(s, []api.StrictMiddlewareFunc{s.guard}, api.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, fail(http.StatusBadRequest, "The request is not valid: %v", err))
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) { writeError(w, err) },
	})
	routes := api.HandlerWithOptions(strict, api.StdHTTPServerOptions{
		BaseURL: "/api/v1",
		ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, fail(http.StatusBadRequest, "The request is not valid: %v", err))
		},
	})
	return early(withUploads(routes, http.MaxBytesHandler(routes, maxBody)))
}

// early turns away who may not send a request before its body is read. A few
// megabytes of JSON can need hundreds of times as much memory once they are
// configuration, so a stranger could take the whole memory of the firewall.
func early(next http.Handler) http.Handler {
	small := http.MaxBytesHandler(next, maxSmall)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := from(r.Context())
		switch {
		case !c.signedIn && !openPath(r.URL.Path):
			writeError(w, c.refusal())
		case !c.signedIn, c.Rights&(model.Operate|model.Configure|model.Objects|model.Manage) == 0:
			small.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// Handler returns the handler for HTTPS, or for the local socket.
func (s *Server) Handler(local bool) http.Handler {
	mux := http.NewServeMux()
	calls := s.calls()
	mux.Handle("/api/", s.identify(local, calls))
	if !local {
		s.agents(mux, calls)
	}
	mux.Handle(dnsfilter.ScreensPath, s.identify(local, http.HandlerFunc(s.filterScreens)))
	if s.web != nil {
		mux.Handle("/", s.static())
	}
	// Browsers send the cookie by themselves, so refuse requests that another
	// site started.
	// SAML services answer with a form from their own site. The answer is
	// signed and tied to the browser.
	cross := http.NewCrossOriginProtection()
	cross.AddInsecureBypassPattern("POST /api/v1/sign-in/{provider}/acs")
	full := headers(cross.Handler(mux))
	if local {
		return full
	}
	keys := s.onlyKeys(calls)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.onlyAPI(r) {
			keys.ServeHTTP(w, r)
			return
		}
		full.ServeHTTP(w, r)
	})
}

// calls answers the API, also that of managed firewalls, for a caller that is known.
func (s *Server) calls() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/v1/", s.routes())
	if s.Central != nil {
		mux.Handle(firewallAPI, http.MaxBytesHandler(http.HandlerFunc(s.passOn), maxBody))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, fail(http.StatusNotFound, "There is no such address in the API"))
	})
	return mux
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'"+trustSource(r.Host)+"; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

var hostRE = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?$`)

// trustSource allows the page about the certificate to try whether the browser
// trusts it, on another port of this firewall.
func trustSource(host string) string {
	m := hostRE.FindStringSubmatch(host)
	if m == nil {
		return ""
	}
	return fmt.Sprintf(" https://%s:%d", m[1], model.TrustPort)
}

// static serves the web interface. Unknown paths get the start page, because
// the interface handles its own addresses.
func (s *Server) static() http.Handler {
	files := http.FileServerFS(s.web)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
			if st, err := fs.Stat(s.web, p); err != nil || st.IsDir() {
				r = r.Clone(r.Context())
				r.URL.Path = "/"
				p = "index.html"
			}
			// The time of the file would not do: it is older after going back
			// to an earlier version, and browsers would keep the newer page.
			if b, err := fs.ReadFile(s.web, p); err == nil {
				w.Header().Set("ETag", fmt.Sprintf(`"%x"`, sha256.Sum256(b)))
				r.Header.Del("If-Modified-Since")
			}
		}
		files.ServeHTTP(w, r)
	})
}

// ---- configuration ----

func (s *Server) GetRunningConfig(context.Context, api.GetRunningConfigRequestObject) (api.GetRunningConfigResponseObject, error) {
	c, _ := s.engine.Running()
	return api.GetRunningConfig200JSONResponse(model.MaskSecrets(c)), nil
}

func (s *Server) GetDraft(context.Context, api.GetDraftRequestObject) (api.GetDraftResponseObject, error) {
	return api.GetDraft200JSONResponse(s.engine.Draft()), nil
}

func (s *Server) PutDraft(ctx context.Context, r api.PutDraftRequestObject) (api.PutDraftResponseObject, error) {
	s.follow(ctx, r.Body)
	if err := s.assign(ctx, &r.Body.Config); err != nil {
		return nil, err
	}
	s.startQuarantine(ctx, &r.Body.Config)
	erase := r.Body.DeleteData
	if erase != nil {
		// An app can have more than one container.
		before := s.engine.DraftConfig()
		all := []string{}
		for _, n := range *erase {
			all = append(all, catalog.With(before, n)...)
		}
		erase = &all
	}
	d, err := s.engine.SetDraftAndData(r.Body.Revision, r.Body.Config, erase, s.guards(ctx)...)
	return api.PutDraft200JSONResponse(d), err
}

func (s *Server) RenameEntry(ctx context.Context, r api.RenameEntryRequestObject) (api.RenameEntryResponseObject, error) {
	// The draft is read here, with its secrets, which belong to names.
	c, err := model.RenameEntry(s.engine.RawDraft(), model.Str(r.Body.Shared), r.Body.Collection, r.Body.From, r.Body.To)
	if err != nil {
		return nil, fail(http.StatusUnprocessableEntity, "%v", err)
	}
	d, err := s.engine.SetDraft(r.Body.Revision, c, s.guards(ctx)...)
	return api.RenameEntry200JSONResponse(d), err
}

func (s *Server) ReplaceEntry(ctx context.Context, r api.ReplaceEntryRequestObject) (api.ReplaceEntryResponseObject, error) {
	c, err := model.ReplaceEntry(s.engine.RawDraft(), model.Str(r.Body.Shared), r.Body.Collection, r.Body.Name, r.Body.With)
	if err != nil {
		return nil, fail(http.StatusUnprocessableEntity, "%v", err)
	}
	d, err := s.engine.SetDraft(r.Body.Revision, c, s.guards(ctx)...)
	return api.ReplaceEntry200JSONResponse(d), err
}

func (s *Server) GetReferences(_ context.Context, r api.GetReferencesRequestObject) (api.GetReferencesResponseObject, error) {
	l, err := model.References(s.engine.RawDraft(), model.Str(r.Params.Shared), r.Params.Collection, r.Params.Name)
	if err != nil {
		return nil, fail(http.StatusUnprocessableEntity, "%v", err)
	}
	return api.GetReferences200JSONResponse(l), nil
}

func (s *Server) DiscardDraft(context.Context, api.DiscardDraftRequestObject) (api.DiscardDraftResponseObject, error) {
	d, err := s.engine.Discard()
	return api.DiscardDraft200JSONResponse(d), err
}

func (s *Server) LoadVersion(ctx context.Context, r api.LoadVersionRequestObject) (api.LoadVersionResponseObject, error) {
	d, err := s.engine.Load(r.Body.Version, s.guards(ctx)...)
	return api.LoadVersion200JSONResponse(d), err
}

func checkCommit(q *api.CommitRequest) error {
	if n := model.Int(q.ConfirmMinutes); n < 0 || n > 60 {
		return fail(http.StatusUnprocessableEntity, "The time to confirm must be between 0 and 60 minutes")
	}
	if len(model.Str(q.Comment)) > 500 {
		return fail(http.StatusUnprocessableEntity, "The comment is too long")
	}
	return nil
}

func (s *Server) committed(v api.Version, err error) (api.Version, error) {
	if err == nil {
		s.auth.Sweep()
		s.OnSetup()
	}
	return v, err
}

func (s *Server) CommitDraft(ctx context.Context, r api.CommitDraftRequestObject) (api.CommitDraftResponseObject, error) {
	if err := checkCommit(r.Body); err != nil {
		return nil, err
	}
	v, err := s.committed(s.engine.Commit(ctx, from(ctx).Name, r.Body.Revision, model.Str(r.Body.Comment), minutes(r.Body.ConfirmMinutes), s.guards(ctx)...))
	return api.CommitDraft200JSONResponse(v), err
}

func (s *Server) RestoreVersion(ctx context.Context, r api.RestoreVersionRequestObject) (api.RestoreVersionResponseObject, error) {
	from(ctx).detail = fmt.Sprintf("version %d", r.Version)
	if err := checkCommit(r.Body); err != nil {
		return nil, err
	}
	v, err := s.committed(s.engine.Restore(ctx, from(ctx).Name, r.Version, r.Body.Revision, model.Str(r.Body.Comment), minutes(r.Body.ConfirmMinutes), s.guards(ctx)...))
	return api.RestoreVersion200JSONResponse(v), err
}

func (s *Server) ConfirmCommit(ctx context.Context, _ api.ConfirmCommitRequestObject) (api.ConfirmCommitResponseObject, error) {
	var guards []engine.Guard
	if c := from(ctx); c.limited() {
		// What somebody else changes is not for this key to keep.
		guards = append(guards, func(old, next model.Config) error { return within(c.Sections, model.Diff(old, next)) })
	}
	v, err := s.engine.Confirm(guards...)
	return api.ConfirmCommit200JSONResponse(v), err
}

func (s *Server) CancelCommit(ctx context.Context, _ api.CancelCommitRequestObject) (api.CancelCommitResponseObject, error) {
	v, err := s.engine.Cancel(ctx, watch(ctx))
	return api.CancelCommit200JSONResponse(v), err
}

func (s *Server) GetHistory(context.Context, api.GetHistoryRequestObject) (api.GetHistoryResponseObject, error) {
	h, err := s.engine.History()
	return api.GetHistory200JSONResponse(h), err
}

func (s *Server) GetVersion(_ context.Context, r api.GetVersionRequestObject) (api.GetVersionResponseObject, error) {
	v, err := s.engine.Version(r.Version)
	return api.GetVersion200JSONResponse(v), err
}

// ---- objects ----

func (s *Server) GetObjects(context.Context, api.GetObjectsRequestObject) (api.GetObjectsResponseObject, error) {
	return api.GetObjects200JSONResponse(s.engine.Objects().Status("")), nil
}

func (s *Server) UpdateObject(ctx context.Context, r api.UpdateObjectRequestObject) (api.UpdateObjectResponseObject, error) {
	from(ctx).detail = strings.TrimSpace(r.Name + " added " + strings.Join(model.List(r.Body.Add), " ") + " removed " + strings.Join(model.List(r.Body.Remove), " "))
	err := s.engine.Objects().Update(r.Name, model.List(r.Body.Add), model.List(r.Body.Remove), minutes(r.Body.TtlMinutes))
	s.credit(ctx, r.Name, err)
	st, err := s.object(r.Name, err)
	return api.UpdateObject200JSONResponse(st), err
}

func (s *Server) ReplaceObject(ctx context.Context, r api.ReplaceObjectRequestObject) (api.ReplaceObjectResponseObject, error) {
	from(ctx).detail = fmt.Sprintf("%s, %d entries", r.Name, len(r.Body.Entries))
	err := s.engine.Objects().Replace(r.Name, r.Body.Entries, minutes(r.Body.TtlMinutes))
	s.credit(ctx, r.Name, err)
	st, err := s.object(r.Name, err)
	return api.ReplaceObject200JSONResponse(st), err
}

// credit remembers who fills an object, for the pages that show it.
func (s *Server) credit(ctx context.Context, name string, err error) {
	if c := from(ctx); err == nil && c.Name != "" {
		s.engine.Objects().Credit(name, c.Name)
	}
}

func minutes(n *int) time.Duration { return time.Duration(max(model.Int(n), 0)) * time.Minute }

func (s *Server) object(name string, err error) (api.ObjectStatus, error) {
	if errors.Is(err, objects.ErrNotFound) || errors.Is(err, objects.ErrNotDynamic) {
		return api.ObjectStatus{}, err
	} else if err != nil {
		return api.ObjectStatus{}, fail(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
	}
	if st := s.engine.Objects().Status(name); len(st) == 1 {
		return st[0], nil
	}
	return api.ObjectStatus{}, objects.ErrNotFound
}

// Serve answers on the local socket and on the TLS listener until ctx ends.
// redirect, if any, gets what comes in on port 443.
func (s *Server) Serve(ctx context.Context, socket, tls, redirect net.Listener) error {
	serve := func(l net.Listener, handler http.Handler) (*http.Server, <-chan error) {
		h := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       60 * time.Second,
			IdleTimeout:       2 * time.Minute,
			ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		}
		if l != socket {
			h.ConnContext = withArrival
		}
		done := make(chan error, 1)
		go func() { done <- h.Serve(l) }()
		return h, done
	}
	a, aDone := serve(socket, s.Handler(true))
	outside := s.Handler(false)
	b, bDone := serve(tls, outside)
	if redirect != nil {
		r, _ := serve(redirect, toWeb(func() int { return model.WebPort(s.engine.View()) }, outside))
		defer r.Close()
	}
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.auth.Sweep()
			}
		}
	}()
	var err error
	select {
	case <-ctx.Done():
	case err = <-aDone:
	case err = <-bDone:
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = a.Shutdown(stop), b.Shutdown(stop)
	s.auth.SaveKeys()
	return err
}
