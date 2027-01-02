package server

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/audit"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/console"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// With this prefix, browsers only take the cookie from this very host.
	cookieName = render.WebCookie
	flowCookie = "ngfw_signin"
	rootUser   = "root"
)

const everything = model.Read | model.Operate | model.Objects | model.Manage | model.Metrics | model.Propose | model.Configure

// caller says who sent a request.
type caller struct {
	auth.Caller
	signedIn bool
	session  string // the session token, not set for API keys
	refused  error  // why an API key that exists does not work now
	agent    bool   // through the MCP server
	addr     string
	request  *http.Request
	detail   string // for the audit record
}

type callerKey struct{}

// limited reports whether the caller is an API key that may do less than its role.
func (c *caller) limited() bool { return c.Approval || len(c.Sections) > 0 }

// refusal tells somebody who is not signed in why.
func (c *caller) refusal() error {
	if c.refused != nil {
		return c.refused
	}
	return fail(http.StatusUnauthorized, "Sign in first")
}

func from(ctx context.Context) *caller {
	if c, ok := ctx.Value(callerKey{}).(*caller); ok {
		return c
	}
	return &caller{}
}

func tokenOf(r *http.Request) string {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return t
	}
	if c, err := r.Cookie(cookieName); err == nil {
		return c.Value
	}
	return ""
}

// open lists the operations that work without signing in.
var open = []string{"GetSetup", "CompleteSetup", "CreateSession", "GetSignInOptions", "StartSignIn", "FinishSignIn", "FinishSamlSignIn", "GetSamlMetadata",
	"GetDecryptionAuthority", "DownloadDecryptionAuthority"}

// openPath reports whether a path can belong to one of these. The guard still
// looks at the operation itself.
func openPath(p string) bool {
	p = strings.TrimPrefix(p, "/api/v1")
	return p == "/setup" || p == "/session" || p == "/sign-in" || strings.HasPrefix(p, "/sign-in/") || p == "/decryption/authority" || strings.HasPrefix(p, "/decryption/authority/")
}

// needs lists the operations with other rules than: reading needs Read, and
// everything else needs Operate. Zero is for everyone who signed in.
var needs = map[string]model.Rights{
	"GetApiDescription": 0,
	"GetSession":        0, "DeleteSession": 0, "ChangePassword": 0, "GetDesk": 0, "SetDesk": 0,
	"SetChangelogSeen": model.Read,
	"GetUsers":         0, "CreateToken": 0, "DeleteToken": 0, "UpdateToken": 0, "RotateToken": 0, "GetApiStatus": 0,
	"GetAuthorization": 0, "AuthorizeClient": 0,
	// Limited API keys have these rights and not Operate.
	"PutDraft": model.Configure, "RenameEntry": model.Configure, "ReplaceEntry": model.Configure, "CommitDraft": model.Configure, "ConfirmCommit": model.Configure,
	"CancelCommit": model.Configure, "CommitChange": model.Configure, "ApplyChangeRequest": model.Configure,
	"CreateChangeRequest": model.Propose, "RejectChangeRequest": model.Propose,
	"BeginTwoFactor": 0, "EnableTwoFactor": 0, "DisableTwoFactor": 0,
	"SetUserPassword": model.Manage, "ResetTwoFactor": model.Manage, "GetAudit": model.Manage,
	"GetAssistant": model.Manage, "GetAssistantModels": model.Manage, "AskAssistant": model.Manage, "CheckWithAssistant": model.Manage, "GetConversation": model.Manage,
	"AnalyzeIncident": model.Manage, "ContinueConversation": model.Manage, "DeleteConversation": model.Manage, "ApplyProposal": model.Manage,
	"GetMetrics":     model.Metrics,
	"InviteFirewall": model.Manage, "JoinCentral": model.Manage, "LeaveCentral": model.Manage,
	"CreateCluster": model.Manage, "InviteMember": model.Manage, "JoinCluster": model.Manage, "LeaveCluster": model.Manage, "RemoveMember": model.Manage,
	"UploadPortalImage": model.Configure, "DeletePortalImage": model.Configure, "PreviewPortalPage": model.Read,
	// Devices run these files when they start.
	"UploadBootFile": model.Manage, "DeleteBootFile": model.Manage,
	"UploadUpdate": model.Manage, "InstallUpdate": model.Manage, "StartSystem": model.Manage, "SynchronizeSystem": model.Manage, "MirrorDrive": model.Manage, "RemoveDrive": model.Manage,
	"BackupConfig": model.Manage, "CopyBackup": model.Manage, "StartWorkloadBackup": model.Manage, "DeleteWorkloadBackup": model.Manage, "DeleteStorageDisk": model.Manage, "TestStorageProfile": model.Manage, "RestoreWorkload": model.Manage, "ForgetBackupKey": model.Manage, "StartBackupSignIn": model.Manage, "FinishBackupSignIn": model.Manage, "ControlPower": model.Manage,
	// A recording can hold passwords and other private data. A question about
	// the policies changes nothing.
	// Whoever knows a voucher can use it.
	"GetVouchers": model.Operate,
	// Somebody can be signed in on it.
	"OpenVirtualMachineScreen": model.Operate,
	"GetVisitors":              0, "EndVisitor": model.Manage,
	"CapturePackets": model.Manage, "TestRadiusServer": model.Manage, "TestPolicy": model.Read, "FindFreeAddress": model.Read,
	"GetObjects": model.Read | model.Objects, "UpdateObject": model.Objects, "ReplaceObject": model.Objects, "ReplaceKubernetesCluster": model.Objects,
	"ForgetSshHostKey": model.Manage, "DecideSshRequest": model.Manage, "TypeInSshSession": model.Manage, "GetSshRecordings": model.Manage, "GetSshRecording": model.Manage,
}

// Operations that a user without the required second factor can still use.
var enrolling = []string{"GetSession", "DeleteSession", "BeginTwoFactor", "EnableTwoFactor"}

// Operations that only a person may use. An API key must not make another one, and
// must not approve what it asked for.
var personal = []string{"ApplyChangeRequest", "GetAuthorization", "AuthorizeClient", "ChangePassword", "CreateToken", "DeleteToken", "UpdateToken", "RotateToken", "BeginTwoFactor", "EnableTwoFactor", "DisableTwoFactor", "SetUserPassword", "ResetTwoFactor"}

func allowed(op string, c *caller) error {
	if slices.Contains(open, op) {
		return nil
	}
	if !c.signedIn {
		return c.refusal()
	}
	if c.NeedsTwoFactor && !slices.Contains(enrolling, op) {
		return fail(http.StatusForbidden, "Set up your second factor first")
	}
	if c.Token != "" && slices.Contains(personal, op) {
		return fail(http.StatusForbidden, "This does not work with an API key. Sign in instead")
	}
	need, special := needs[op]
	if !special {
		need = model.Operate
		if c.request.Method == http.MethodGet {
			need = model.Read
		}
	}
	if need != 0 && c.Rights&need == 0 {
		switch {
		case c.Ceiling&need == 0 || !c.limited():
		case c.Approval && need&(model.Configure|model.Operate) != 0:
			return fail(http.StatusForbidden, "Changes of this API key need approval. Ask for them with POST /change-requests, or the tool request_change")
		default:
			return fail(http.StatusForbidden, "The limits of this API key do not allow this")
		}
		return fail(http.StatusForbidden, "Your role does not allow this")
	}
	return nil
}

// onlyPortal keeps users without a role out of this interface while they have the SSL
// VPN portal, where they find what is theirs. Without the portal they may sign in to
// look after their own account.
func (s *Server) onlyPortal(r model.Rights) error {
	c := s.engine.View()
	if _, on := model.Portal(c); !on || r != 0 {
		return nil
	}
	return fail(http.StatusForbidden, "This account does not manage the firewall. Sign in on the portal at https://%s instead", model.PortalHost(c))
}

// identify finds out who sent a request. Requests on the local socket come
// from root, because only root can open it.
func (s *Server) identify(local bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := &caller{}
		peer := console.From(r.Context())
		if local {
			c.signedIn = true
			c.Caller = auth.Caller{Name: rootUser, Rights: everything}
		} else {
			c.addr, _, _ = net.SplitHostPort(r.RemoteAddr)
			if peer != nil {
				if c.addr = peer.Address; c.addr == console.Local {
					c.addr = "" // as in the record of root
				}
			}
			if t := tokenOf(r); t != "" {
				var err error
				c.Caller, err = s.auth.Use(t, c.addr)
				switch {
				case err != nil:
					// What it may do is not for somebody who may not use it here.
					c.Caller, c.refused = auth.Caller{}, nil
					if !errors.Is(err, auth.ErrWrong) {
						c.refused = err
					}
				case c.OnlyMCP && !agentPath(r.URL.Path):
					c.Caller, c.refused = auth.Caller{}, fail(http.StatusForbidden, "This access is only for the MCP server")
				default:
					if c.signedIn = true; c.Token == "" {
						c.session = t
					}
				}
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), callerKey{}, c))
		c.request = r
		next.ServeHTTP(w, r)
	})
}

// guard refuses what the caller may not do, and writes everything that changes
// something to the audit record.
func (s *Server) guard(f api.StrictHandlerFunc, op string) api.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		c := from(ctx)
		err := allowed(op, c)
		if err == nil && c.session != "" && op != "DeleteSession" && !slices.Contains(open, op) {
			// The portal can be newer than the session, which is over then.
			if s.onlyPortal(c.Rights) != nil {
				s.auth.Close(c.session)
				err = fail(http.StatusUnauthorized, "Sign in first")
			}
		}
		var out any
		if err == nil {
			out, err = f(ctx, w, r, request)
		}
		if (r.Method != http.MethodGet || op == "FinishSignIn" || op == "CapturePackets" || op == "GetSshRecording" || op == "OpenTerminal" || op == "OpenVirtualMachineScreen") && op != "TestPolicy" && op != "FindFreeAddress" && op != "SetDesk" && op != "SetChangelogSeen" && (op != "ReplaceKubernetesCluster" && op != "TypeInSshSession" || err != nil || c.detail != "") && c.Name != "" {
			action := schema.Summary(op)
			if op == "FinishSignIn" || op == "FinishSamlSignIn" {
				action = "Sign in" // as in refusal
			}
			s.record(c, action, err)
		}
		return out, err
	}
}

func (s *Server) record(c *caller, action string, err error) {
	e := api.AuditEntry{User: c.Name, Action: action, Ok: err == nil}
	detail := c.detail
	if err != nil {
		detail = strings.TrimPrefix(detail+": "+err.Error(), ": ")
	}
	for to, v := range map[**string]string{&e.Address: c.addr, &e.Token: c.Token, &e.Detail: detail} {
		if v != "" {
			*to = &v
		}
	}
	s.audit.Add(e)
}

// describe writes changes in one line.
func describe(changes []api.Change) string {
	var out []string
	for i, x := range changes {
		if i == 20 {
			out = append(out, fmt.Sprintf("and %d more", len(changes)-i))
			break
		}
		s := string(x.Kind) + " " + strings.Join(x.Path, " ")
		if x.Before != nil {
			s += " from " + *x.Before
		}
		if x.After != nil {
			s += " to " + *x.After
		}
		if len(s) > 300 {
			s = strings.ToValidUTF8(s[:300], "") + "..."
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// watch notes what a caller changes, and leaves users, sign-in and the SSH
// bastion to administrators.
func watch(ctx context.Context) engine.Guard {
	c := from(ctx)
	return func(old, next model.Config) error {
		changes := model.Diff(old, next)
		c.detail = describe(changes)
		if c.Token != "" && newKeys(old, next) {
			return fail(http.StatusForbidden, "An API key cannot make or change API keys. Sign in instead")
		}
		if err := within(c.Sections, changes); err != nil {
			return err
		}
		if c.Rights&model.Manage == 0 && model.AccessChanged(changes) {
			return fail(http.StatusForbidden, "Only an administrator can change users, groups, sign-in, access to the API, remote RADIUS servers, the SSH bastion, the assistant and backups elsewhere")
		}
		return nil
	}
}

// takeOver moves the users of earlier versions into the configuration.
func takeOver(e *engine.Engine, path string) error {
	var old map[string]struct {
		Hash []byte `json:"hash"`
	}
	if err := store.ReadJSON(path, &old); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("reading users: %w", err)
	}
	if u, ok := old[model.AdminUser]; ok && model.NeedsAdmin(e.View()) {
		h := string(u.Hash)
		if err := e.EditUsers(func(users *[]api.User) error {
			*users = slices.DeleteFunc(*users, func(u api.User) bool { return u.Name == model.AdminUser })
			*users = append(*users, api.User{Name: model.AdminUser, Role: model.Ptr(api.RoleAdmin), Password: &h})
			return nil
		}); err != nil {
			return err
		}
	}
	return os.Remove(path)
}

func (s *Server) GetSetup(context.Context, api.GetSetupRequestObject) (api.GetSetupResponseObject, error) {
	return api.GetSetup200JSONResponse{Required: s.auth.SetupCode() != ""}, nil
}

func (s *Server) CompleteSetup(ctx context.Context, r api.CompleteSetupRequestObject) (api.CompleteSetupResponseObject, error) {
	c := from(ctx)
	c.Name = model.AdminUser
	if err := s.auth.Setup(c.addr, r.Body.Code, r.Body.Password); err != nil {
		return nil, err
	}
	s.OnSetup()
	return api.CompleteSetup204Response{}, nil
}

func sessionCookie(token string, expires time.Time) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: token, Path: "/", Expires: expires, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

func describeSession(c auth.Caller) api.Session {
	out := api.Session{Username: c.Name, Role: model.RoleFor(c.Rights)}
	if c.Account {
		out.Account = model.Ptr(true)
	}
	if c.NeedsTwoFactor {
		out.NeedsTwoFactor = model.Ptr(true)
	}
	if !c.Expires.IsZero() {
		out.Expires = &c.Expires
	}
	return out
}

func (s *Server) CreateSession(ctx context.Context, r api.CreateSessionRequestObject) (api.CreateSessionResponseObject, error) {
	c := from(ctx)
	// An unknown name can be a password typed in the wrong place.
	c.Name = "unknown"
	if _, ok := model.User(s.engine.View(), r.Body.Username); ok {
		c.Name = r.Body.Username
	}
	var login auth.Login
	var err error
	if peer := console.From(ctx); peer != nil {
		// Linux saw the password or key. It says who this is, not the request.
		c.Name = peer.Name
		login, err = peer.Login(model.Str(r.Body.Code))
	} else {
		login, err = s.auth.Check(c.addr, r.Body.Username, r.Body.Password, model.Str(r.Body.Code))
	}
	if err != nil {
		return nil, err
	}
	c.Name, c.detail = login.User, login.Provider
	token, expires := s.auth.Open(c.addr, login)
	who, _ := s.auth.Lookup(token)
	if err := s.onlyPortal(who.Rights); err != nil {
		s.auth.Close(token)
		return nil, err
	}
	out := describeSession(who)
	out.Token = &token
	return api.CreateSession200JSONResponse{Body: out, Headers: api.CreateSession200ResponseHeaders{SetCookie: sessionCookie(token, expires).String()}}, nil
}

func (s *Server) GetSession(ctx context.Context, _ api.GetSessionRequestObject) (api.GetSessionResponseObject, error) {
	return api.GetSession200JSONResponse(describeSession(from(ctx).Caller)), nil
}

func (s *Server) DeleteSession(ctx context.Context, _ api.DeleteSessionRequestObject) (api.DeleteSessionResponseObject, error) {
	s.auth.Close(from(ctx).session)
	return api.DeleteSession204Response{}, nil
}

func (s *Server) ChangePassword(ctx context.Context, r api.ChangePasswordRequestObject) (api.ChangePasswordResponseObject, error) {
	c := from(ctx)
	if c.Name == rootUser {
		// Root on the console can always get back in as admin.
		if err := s.auth.SetAdmin(r.Body.New); err != nil {
			return nil, err
		}
		s.OnSetup()
		return api.ChangePassword204Response{}, nil
	}
	if err := s.auth.CheckPassword(c.addr, c.Name, r.Body.Current); err != nil {
		return nil, err
	}
	if err := s.auth.SetPassword(c.Name, r.Body.New); err != nil {
		return nil, err
	}
	s.auth.Renew(c.session)
	s.auth.Sweep()
	return api.ChangePassword204Response{}, nil
}

// ---- outside services ----

func (s *Server) GetSignInOptions(context.Context, api.GetSignInOptionsRequestObject) (api.GetSignInOptionsResponseObject, error) {
	return api.GetSignInOptions200JSONResponse(s.auth.Options()), nil
}

// redirect sends the browser on, with cookies.
type redirect struct {
	to      string
	cookies []*http.Cookie
}

func (r redirect) write(w http.ResponseWriter) error {
	for _, c := range r.cookies {
		http.SetCookie(w, c)
	}
	w.Header().Set("Location", r.to)
	w.WriteHeader(http.StatusFound)
	return nil
}

func (r redirect) VisitStartSignInResponse(w http.ResponseWriter) error      { return r.write(w) }
func (r redirect) VisitFinishSignInResponse(w http.ResponseWriter) error     { return r.write(w) }
func (r redirect) VisitFinishSamlSignInResponse(w http.ResponseWriter) error { return r.write(w) }

// refusal sends the browser back to the sign-in page. Only a code goes along,
// so that a made-up link cannot put its own words there.
func (s *Server) refusal(ctx context.Context, provider, user string, err error) redirect {
	c := from(ctx)
	if user == "" {
		user = "unknown"
	}
	slog.Warn("sign-in through an outside service failed", "service", provider, "error", err)
	failed := *c
	failed.Name, failed.detail = user, provider
	s.record(&failed, "Sign in", err)
	c.Name = "" // recorded already
	code := "failed"
	var r *auth.Refused
	if errors.As(err, &r) {
		code = r.Code
	}
	return redirect{to: "/?error=" + url.QueryEscape(code)}
}

func (s *Server) StartSignIn(ctx context.Context, r api.StartSignInRequestObject) (api.StartSignInResponseObject, error) {
	to, cookie, isSAML, err := s.auth.Start(ctx, r.Provider)
	if err != nil {
		return s.refusal(ctx, r.Provider, "", err), nil
	}
	c := &http.Cookie{Name: flowCookie, Value: cookie, Path: "/api/v1/sign-in", MaxAge: 600, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
	if isSAML {
		c.SameSite = http.SameSiteNoneMode // the service answers with a form from its own site
	}
	return redirect{to, []*http.Cookie{c}}, nil
}

func (s *Server) finish(ctx context.Context, provider string, f func(c *caller, cookie string) (string, string, time.Time, error)) redirect {
	c := from(ctx)
	cookie := ""
	if k, err := c.request.Cookie(flowCookie); err == nil {
		cookie = k.Value
	}
	user, token, expires, err := f(c, cookie)
	if err == nil {
		who, _ := s.auth.Lookup(token)
		if err = s.onlyPortal(who.Rights); err != nil {
			s.auth.Close(token)
			err = &auth.Refused{Code: "no-role", Err: err}
		}
	}
	if err != nil {
		return s.refusal(ctx, provider, user, err)
	}
	c.Name, c.Token, c.detail = user, "", provider
	gone := &http.Cookie{Name: flowCookie, Path: "/api/v1/sign-in", MaxAge: -1, HttpOnly: true, Secure: true}
	return redirect{"/", []*http.Cookie{sessionCookie(token, expires), gone}}
}

func (s *Server) FinishSignIn(ctx context.Context, r api.FinishSignInRequestObject) (api.FinishSignInResponseObject, error) {
	return s.finish(ctx, r.Provider, func(c *caller, cookie string) (string, string, time.Time, error) {
		return s.auth.FinishOIDC(ctx, r.Provider, c.addr, cookie, c.request.URL.Query())
	}), nil
}

func (s *Server) FinishSamlSignIn(ctx context.Context, r api.FinishSamlSignInRequestObject) (api.FinishSamlSignInResponseObject, error) {
	return s.finish(ctx, r.Provider, func(c *caller, cookie string) (string, string, time.Time, error) {
		return s.auth.FinishSAML(c.request, r.Provider, c.addr, cookie)
	}), nil
}

type samlMetadata []byte

func (m samlMetadata) VisitGetSamlMetadataResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, err := w.Write(m)
	return err
}

func (s *Server) GetSamlMetadata(_ context.Context, r api.GetSamlMetadataRequestObject) (api.GetSamlMetadataResponseObject, error) {
	m, err := s.auth.SamlMetadata(r.Provider)
	if err != nil {
		return nil, err
	}
	b, err := xml.MarshalIndent(m, "", "  ")
	return samlMetadata(b), err
}

// ---- users ----

func (s *Server) GetUsers(ctx context.Context, _ api.GetUsersRequestObject) (api.GetUsersResponseObject, error) {
	c := from(ctx)
	all := s.auth.Status()
	if c.Rights&model.Manage == 0 {
		all = slices.DeleteFunc(all, func(u api.UserStatus) bool { return u.Name != c.Name })
	}
	return api.GetUsers200JSONResponse(all), nil
}

func (s *Server) SetUserPassword(ctx context.Context, r api.SetUserPasswordRequestObject) (api.SetUserPasswordResponseObject, error) {
	from(ctx).detail = r.Name
	if err := s.auth.SetPassword(r.Name, r.Body.Password); err != nil {
		return nil, err
	}
	s.auth.Sweep()
	s.OnSetup()
	return api.SetUserPassword204Response{}, nil
}

func (s *Server) ResetTwoFactor(ctx context.Context, r api.ResetTwoFactorRequestObject) (api.ResetTwoFactorResponseObject, error) {
	from(ctx).detail = r.Name
	return api.ResetTwoFactor204Response{}, s.auth.ResetTwoFactor(r.Name)
}

// own lets users change their own API keys, and administrators all.
func own(c *caller, user string) error {
	if c.Name != user && c.Rights&model.Manage == 0 {
		return fail(http.StatusForbidden, "Only an administrator can do this for someone else")
	}
	return nil
}

func (s *Server) BeginTwoFactor(ctx context.Context, _ api.BeginTwoFactorRequestObject) (api.BeginTwoFactorResponseObject, error) {
	c := from(ctx)
	secret, err := s.auth.BeginTwoFactor(c.Name)
	if err != nil {
		return nil, err
	}
	host := s.engine.View().System.Hostname
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + host + ":" + c.Name, RawQuery: "secret=" + secret + "&issuer=" + url.PathEscape("Kuvryn Guard "+host)}
	return api.BeginTwoFactor200JSONResponse{Secret: secret, Url: u.String()}, nil
}

func (s *Server) EnableTwoFactor(ctx context.Context, r api.EnableTwoFactorRequestObject) (api.EnableTwoFactorResponseObject, error) {
	c := from(ctx)
	codes, err := s.auth.EnableTwoFactor(c.addr, c.Name, r.Body.Code)
	return api.EnableTwoFactor200JSONResponse{Codes: codes}, err
}

func (s *Server) DisableTwoFactor(ctx context.Context, r api.DisableTwoFactorRequestObject) (api.DisableTwoFactorResponseObject, error) {
	c := from(ctx)
	return api.DisableTwoFactor204Response{}, s.auth.DisableTwoFactor(c.addr, c.Name, r.Body.Code)
}

func (s *Server) GetAudit(_ context.Context, r api.GetAuditRequestObject) (api.GetAuditResponseObject, error) {
	q := audit.Query{Limit: 200, User: model.Str(r.Params.User), Search: model.Str(r.Params.Search)}
	if r.Params.Limit != nil {
		q.Limit = min(max(*r.Params.Limit, 1), 1000)
	}
	if r.Params.Before != nil {
		q.Before = *r.Params.Before
	}
	if r.Params.Since != nil {
		q.Since = *r.Params.Since
	}
	return api.GetAudit200JSONResponse(s.audit.Read(q)), nil
}
