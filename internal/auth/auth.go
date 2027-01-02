// Package auth signs users in: with a password on this firewall, with an API
// token, or through an outside service. Users themselves are part of the
// configuration.
package auth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	defaultHours = 12
	tokenPrefix  = "kvguard_"
	oldPrefix    = "ngfw_" // tokens from before the product had its name stay valid
	// After this many failures an address has to wait.
	maxFailures   = 5
	failureWindow = 5 * time.Minute
)

var (
	// ErrBlocked is returned to an address with too many failures.
	ErrBlocked = errors.New("too many failed attempts. Try again in a few minutes")
	// ErrWrong is returned for an unknown user or a wrong password or code.
	ErrWrong = errors.New("the user name, password or code is not correct")
	// ErrCodeNeeded is returned when only the second factor is missing.
	ErrCodeNeeded = errors.New("enter the code from your authenticator app")
	// ErrDisabled is returned to a disabled user who knows the password.
	ErrDisabled = errors.New("this user is turned off or has expired")
	// ErrNotAllowed is returned to a user of an outside service who has the
	// right password, but no place on this firewall.
	ErrNotAllowed = errors.New("this account may not sign in here. Ask an administrator of the firewall")
	// ErrSetupCode is returned for a wrong setup code.
	ErrSetupCode = errors.New("the setup code is not correct. The console of the firewall shows it")
	// ErrSetupDone is returned when an administrator exists already.
	ErrSetupDone = errors.New("setup is already complete. Sign in instead")
	// ErrNoTwoFactor is returned when there is no second factor to change.
	ErrNoTwoFactor = errors.New("start with a new setup of the second factor")
	// ErrTokenExists is returned for a token name that is taken.
	ErrTokenExists = errors.New("there already is a token with this name")
	// ErrNoToken is returned for a token that does not exist.
	ErrNoToken = errors.New("there is no such token")
)

// Caller is someone who signed in.
type Caller struct {
	Name     string
	Rights   model.Rights
	Token    string // name of the API token, if one was used
	Provider string // outside service, if one was used
	Expires  time.Time
	// Account says that the user is in the configuration.
	Account bool
	// NeedsTwoFactor allows nothing but setting it up.
	NeedsTwoFactor bool
}

type session struct {
	user     string
	provider string
	account  bool     // the user was in the configuration
	groups   []string // of this configuration, given by the outside service
	password [32]byte // changes when the password does, which ends the session
	expires  time.Time
	addr     netip.Addr
}

// attempts are those of one address that are not decided yet.
type attempts struct {
	now, waiting int
	free         *sync.Cond
}

type failures struct {
	count int
	until time.Time
}

// Auth keeps sessions. They end when the machine restarts.
type Auth struct {
	engine *engine.Engine
	silent silent
	// OnBlocked runs when an address has to wait after repeated failures.
	OnBlocked func(addr string)

	mu        sync.Mutex
	sessions  map[[32]byte]session
	failed    map[string]failures
	trying    map[string]*attempts // by address, like failed
	setupCode string
	enrolling map[string]string    // user to new authenticator secret
	usedStep  map[string]int64     // user to last used code
	tokenUsed map[string]time.Time // user/token to last use
	signedIn  map[string]time.Time
	flows     map[string]flow
	outside   outside
	file      string // where sessions are kept while the service starts again
}

// kept is a session in the file. Neither token nor password can be found from it.
type kept struct {
	Token    []byte     `json:"token,omitempty"` // hash
	User     string     `json:"user"`
	Provider string     `json:"provider,omitempty"`
	Account  bool       `json:"account"`
	Groups   []string   `json:"groups,omitempty"`
	Password []byte     `json:"password"` // hash of the hash
	Expires  time.Time  `json:"expires"`
	Addr     netip.Addr `json:"addr"`
}

func (s session) keep(token []byte) kept {
	return kept{token, s.user, s.provider, s.account, s.groups, s.password[:], s.expires, s.addr}
}

func (k kept) session() session {
	return session{user: k.User, provider: k.Provider, account: k.Account, groups: k.Groups, password: [32]byte(k.Password), expires: k.Expires, addr: k.Addr}
}

// Keep stores sessions in a file, and begins with those in it, so that nobody has
// to sign in again after an update. The file belongs in a directory that the
// machine empties when it starts.
func (a *Auth) Keep(file string) {
	var l []kept
	if err := store.ReadJSON(file, &l); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the sessions of before are unreadable", "error", err)
	}
	a.mu.Lock()
	a.file = file
	for _, k := range l {
		if len(k.Token) == 32 && len(k.Password) == 32 {
			a.sessions[[32]byte(k.Token)] = k.session()
		}
	}
	a.mu.Unlock()
	a.Sweep()
}

// save writes the sessions to the file. The caller holds mu.
func (a *Auth) save() {
	if a.file == "" {
		return
	}
	l := []kept{}
	for t, s := range a.sessions {
		l = append(l, s.keep(t[:]))
	}
	slices.SortFunc(l, func(x, y kept) int { return bytes.Compare(x.Token, y.Token) })
	if err := store.WriteJSON(a.file, l); err != nil {
		slog.Error("the sessions are not saved", "error", err)
	}
}

// New returns the sign-in service for the users of e.
func New(e *engine.Engine) *Auth {
	return &Auth{
		engine: e, OnBlocked: func(string) {}, sessions: map[[32]byte]session{}, failed: map[string]failures{}, trying: map[string]*attempts{},
		enrolling: map[string]string{}, usedStep: map[string]int64{}, tokenUsed: map[string]time.Time{},
		signedIn: map[string]time.Time{}, flows: map[string]flow{},
	}
}

// SetupCode returns the code that lets the console's owner make the first
// administrator, while there is none.
func (a *Auth) SetupCode() string {
	needed := model.NeedsAdmin(a.engine.View())
	a.mu.Lock()
	defer a.mu.Unlock()
	if !needed {
		a.setupCode = ""
	} else if a.setupCode == "" {
		a.setupCode = strings.ToLower(rand.Text()[:10])
	}
	return a.setupCode
}

// where groups addresses that one attacker can easily have.
func where(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.Is4() || ip.Is4In6() {
		return addr
	}
	p, _ := ip.WithZone("").Prefix(64)
	return p.String()
}

// try begins an attempt from an address, which lasts until done runs. Checking a
// password takes a moment, so an address never has more attempts at once than it
// has failures left. Otherwise somebody who sends a thousand guesses together would
// get an answer to each. The others wait for their turn.
func (a *Auth) try(addr string) (done func(), err error) {
	k := where(addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.trying[k]
	if t == nil {
		t = &attempts{free: sync.NewCond(&a.mu)}
		a.trying[k] = t
	}
	t.waiting++
	for err = a.blocked(k); err == nil && t.now >= maxFailures-a.failed[k].count; err = a.blocked(k) {
		t.free.Wait()
	}
	t.waiting--
	if err != nil {
		if t.now == 0 && t.waiting == 0 {
			delete(a.trying, k)
		}
		return nil, err
	}
	t.now++
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if t.now--; t.now == 0 && t.waiting == 0 {
			delete(a.trying, k)
		}
		t.free.Broadcast()
	}, nil
}

// blocked needs mu, and an address from where.
func (a *Auth) blocked(k string) error {
	now := time.Now()
	for other, f := range a.failed {
		if now.After(f.until) {
			delete(a.failed, other)
		}
	}
	if a.failed[k].count >= maxFailures {
		return ErrBlocked
	}
	return nil
}

func (a *Auth) failure(addr string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := where(addr)
	n := a.failed[k].count + 1
	a.failed[k] = failures{n, time.Now().Add(failureWindow)}
	if n == maxFailures {
		go a.OnBlocked(k)
	}
}

// Setup sets the password of the first administrator.
func (a *Auth) Setup(addr, code, password string) error {
	done, err := a.try(addr)
	if err != nil {
		return err
	}
	defer done()
	want := a.SetupCode()
	if want == "" {
		return ErrSetupDone
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(code))), []byte(want)) != 1 {
		a.failure(addr)
		return ErrSetupCode
	}
	return a.SetAdmin(password)
}

// SetAdmin sets the password of the administrator called admin, making that
// user if needed. It is also the way back in from the console.
func (a *Auth) SetAdmin(password string) error {
	h, err := passwd.Hash(password)
	if err != nil {
		return err
	}
	return a.engine.EditUsers(func(users *[]api.User) error {
		i := slices.IndexFunc(*users, func(u api.User) bool { return u.Name == model.AdminUser })
		if i < 0 {
			*users = append(*users, api.User{Name: model.AdminUser})
			i = len(*users) - 1
		}
		u := &(*users)[i]
		u.Password, u.Role, u.Disabled, u.Expires, u.TwoFactor, u.RecoveryCodes = &h, model.Ptr(api.RoleAdmin), nil, nil, nil, nil
		return nil
	})
}

// SetPassword gives a user another password, which ends the user's sessions.
func (a *Auth) SetPassword(name, password string) error {
	h, err := passwd.Hash(password)
	if err != nil {
		return err
	}
	return a.engine.EditUser(name, func(u *api.User) error { u.Password = &h; return nil })
}

// Check verifies a password, here or at an LDAP or RADIUS service, and for
// users who have one the code of the second factor. The VPN and other services
// can use it as well.
func (a *Auth) Check(addr, name, password, code string) (Login, error) {
	l := Login{User: name}
	done, err := a.try(addr)
	if err != nil {
		return l, err
	}
	defer done()
	c := a.engine.View()
	u, _ := model.User(c, name)
	if model.Str(u.Password) != "" || !slices.ContainsFunc(model.Providers(c), model.Directory) {
		if err := a.checkPassword(addr, name, password); err != nil {
			return l, err
		}
	} else {
		who, wrong, err := a.directories(name, password)
		if wrong {
			a.failure(addr)
		}
		if err != nil {
			return l, err
		}
		l = who
		u, _ = model.User(c, l.User)
	}
	return l, a.second(addr, u, code)
}

// CheckSecond is the rest of Check for a user whose password or key was seen
// before.
func (a *Auth) CheckSecond(addr, name, code string) error {
	done, err := a.try(addr)
	if err != nil {
		return err
	}
	defer done()
	u, ok := model.User(a.engine.View(), name)
	if !ok {
		return ErrWrong
	}
	return a.second(addr, u, code)
}

// View is the configuration that sign-in goes by.
func (a *Auth) View() model.Config { return a.engine.View() }

// second refuses a disabled user, and checks the code of one with a second
// factor.
func (a *Auth) second(addr string, u api.User, code string) error {
	if model.Off(u) {
		return ErrDisabled
	}
	if model.Str(u.TwoFactor) == "" {
		return nil
	}
	if code == "" {
		return ErrCodeNeeded
	}
	if !a.checkCode(u, code) {
		a.failure(addr)
		return ErrWrong
	}
	return nil
}

// CheckKey signs a user in with a public key of the configuration instead of a
// password. The caller must have seen the user prove to have the private key.
func (a *Auth) CheckKey(addr, name string, key ssh.PublicKey, code string) (Login, error) {
	l := Login{User: name}
	done, err := a.try(addr)
	if err != nil {
		return l, err
	}
	defer done()
	u, _ := model.User(a.engine.View(), name)
	if !slices.ContainsFunc(model.SSHKeys(u), func(k api.SshKey) bool {
		known := model.PublicKey(k.Key)
		return known != nil && bytes.Equal(known.Marshal(), key.Marshal())
	}) {
		return l, ErrWrong
	}
	return l, a.second(addr, u, code)
}

// CheckPassword verifies only the password.
func (a *Auth) CheckPassword(addr, name, password string) error {
	done, err := a.try(addr)
	if err != nil {
		return err
	}
	defer done()
	return a.checkPassword(addr, name, password)
}

func (a *Auth) checkPassword(addr, name, password string) error {
	u, _ := model.User(a.engine.View(), name)
	if !passwd.Check(model.Str(u.Password), password) {
		a.failure(addr)
		return ErrWrong
	}
	return nil
}

func (a *Auth) checkCode(u api.User, code string) bool {
	a.mu.Lock()
	n, ok := passwd.CheckCode(model.Str(u.TwoFactor), code, time.Now(), a.usedStep[u.Name])
	if ok {
		a.usedStep[u.Name] = n
	}
	a.mu.Unlock()
	if ok {
		return true
	}
	if _, ok := passwd.UseRecoveryCode(model.Str(u.RecoveryCodes), code); !ok {
		return false
	}
	// Checked again inside, so that two sign-ins at once cannot share a code.
	err := a.engine.EditUser(u.Name, func(u *api.User) error {
		left, ok := passwd.UseRecoveryCode(model.Str(u.RecoveryCodes), code)
		if !ok {
			return ErrWrong
		}
		u.RecoveryCodes = &left
		return nil
	})
	return err == nil
}

// Open starts a session for a user who passed Check.
func (a *Auth) Open(addr string, l Login) (token string, expires time.Time) {
	s := begin(a.engine.View(), l)
	if ip, err := netip.ParseAddr(addr); err == nil {
		s.addr = ip.Unmap().WithZone("")
	}
	token = rand.Text() + rand.Text()
	a.mu.Lock()
	a.sessions[sha256.Sum256([]byte(token))] = s
	a.save()
	a.signedIn[s.user] = time.Now()
	a.mu.Unlock()
	a.Sweep()
	return token, s.expires
}

// Proof is that somebody signed in elsewhere than on the web interface. It has
// no token, so nobody can use the API with it.
type Proof struct{ s session }

// Prove returns the proof for a login of now.
func (a *Auth) Prove(l Login) Proof {
	a.mu.Lock()
	a.signedIn[l.User] = time.Now()
	a.mu.Unlock()
	return Proof{begin(a.engine.View(), l)}
}

// Caller says who signed in, and whether that still counts. Among others, it
// does not when the time is over, or the user is turned off or got another
// password.
func (p Proof) Caller(c model.Config) (Caller, bool) { return p.s.caller(c) }

// Groups lists the groups that the outside service gave.
func (p Proof) Groups() []string { return p.s.groups }

// MarshalJSON lets the holder keep a proof while the service starts again.
func (p Proof) MarshalJSON() ([]byte, error) { return json.Marshal(p.s.keep(nil)) }

// UnmarshalJSON reads what MarshalJSON wrote.
func (p *Proof) UnmarshalJSON(b []byte) error {
	var k kept
	if err := json.Unmarshal(b, &k); err != nil {
		return err
	}
	if len(k.Password) != 32 {
		return errors.New("this is not a proof of a sign-in")
	}
	p.s = k.session()
	return nil
}

func begin(c model.Config, l Login) session {
	s := session{user: l.User, provider: l.Provider, groups: l.Groups}
	hours := defaultHours
	if h := model.Int(c.SignIn.SessionHours); h > 0 {
		hours = h
	}
	u, known := model.User(c, s.user)
	s.account = known
	s.password = sha256.Sum256([]byte(model.Str(u.Password)))
	s.expires = time.Now().Add(time.Duration(hours) * time.Hour)
	return s
}

// caller turns a session into what it allows now, or nothing if it ended.
func (s session) caller(c model.Config) (Caller, bool) {
	u, known := model.User(c, s.user)
	out := Caller{Name: s.user, Provider: s.provider, Expires: s.expires, Account: known}
	if !time.Now().Before(s.expires) || model.Off(u) {
		return out, false
	}
	// Somebody else may have got the name since.
	if known != s.account {
		return out, false
	}
	if s.provider == "" {
		if !known || s.password != sha256.Sum256([]byte(model.Str(u.Password))) {
			return out, false
		}
		out.NeedsTwoFactor = model.Bool(c.SignIn.RequireTwoFactor) && model.Str(u.TwoFactor) == ""
	} else if !slices.ContainsFunc(model.Providers(c), func(p api.Provider) bool { return p.Name == s.provider && !model.Bool(p.Disabled) }) {
		return out, false
	}
	out.Rights = model.UserRights(c, s.user, slices.Concat(s.groups, model.GroupsOf(c, s.user)))
	return out, true
}

// Lookup finds out who sends a session or API token.
func (a *Auth) Lookup(token string) (Caller, bool) {
	c := a.engine.View()
	if strings.HasPrefix(token, tokenPrefix) || strings.HasPrefix(token, oldPrefix) {
		return a.lookupToken(c, passwd.Digest(token))
	}
	a.mu.Lock()
	s, ok := a.sessions[sha256.Sum256([]byte(token))]
	a.mu.Unlock()
	if !ok {
		return Caller{}, false
	}
	return s.caller(c)
}

func (a *Auth) lookupToken(c model.Config, digest string) (Caller, bool) {
	for _, u := range c.Users {
		if u.Tokens == nil || model.Off(u) {
			continue
		}
		for _, t := range *u.Tokens {
			if subtle.ConstantTimeCompare([]byte(model.Str(t.Hash)), []byte(digest)) != 1 || model.Bool(t.Disabled) {
				continue
			}
			out := Caller{Name: u.Name, Token: t.Name, Rights: model.UserRights(c, u.Name, model.GroupsOf(c, u.Name))}
			if s := model.Str(t.Expires); s != "" {
				end, err := time.Parse(time.RFC3339, s)
				if err != nil || !time.Now().Before(end) {
					return Caller{}, false
				}
				out.Expires = end
			}
			if t.Role != nil {
				out.Rights &= model.RightsOf(t.Role)
			}
			a.mu.Lock()
			a.tokenUsed[u.Name+"/"+t.Name] = time.Now()
			a.mu.Unlock()
			return out, true
		}
	}
	return Caller{}, false
}

// Close ends a session.
func (a *Auth) Close(token string) {
	a.mu.Lock()
	delete(a.sessions, sha256.Sum256([]byte(token)))
	a.save()
	a.mu.Unlock()
	a.Sweep()
}

// Renew keeps one session alive after its user got a new password.
func (a *Auth) Renew(token string) {
	k := sha256.Sum256([]byte(token))
	c := a.engine.View()
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[k]; ok {
		u, _ := model.User(c, s.user)
		s.password = sha256.Sum256([]byte(model.Str(u.Password)))
		a.sessions[k] = s
		a.save()
	}
}

// Sweep forgets sessions that ended, and tells policies which addresses belong
// to signed-in users. Call it after every commit and now and then.
func (a *Auth) Sweep() {
	c := a.engine.View()
	var known []identity.Entry
	a.mu.Lock()
	before := len(a.sessions)
	for k, s := range a.sessions {
		who, ok := s.caller(c)
		if !ok {
			delete(a.sessions, k)
			continue
		}
		if model.Bool(c.SignIn.IdentifyDevices) && s.addr.IsValid() && !who.NeedsTwoFactor {
			known = append(known, identity.Entry{Addr: s.addr, User: s.user, Groups: s.groups})
		}
	}
	if len(a.sessions) != before {
		a.save()
	}
	for k, f := range a.flows {
		if time.Now().After(f.expires) {
			delete(a.flows, k)
		}
	}
	a.mu.Unlock()
	a.engine.Identities().Set("sign-in", known)
}

// ---- second factor ----

// BeginTwoFactor makes a new secret, which counts once EnableTwoFactor gets a
// code made with it.
func (a *Auth) BeginTwoFactor(name string) (secret string, err error) {
	if _, ok := model.User(a.engine.View(), name); !ok {
		return "", engine.ErrNoUser
	}
	secret = passwd.NewSecret()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.enrolling[name] = secret
	return secret, nil
}

// EnableTwoFactor turns the second factor on and returns recovery codes.
func (a *Auth) EnableTwoFactor(addr, name, code string) ([]string, error) {
	done, err := a.try(addr)
	if err != nil {
		return nil, err
	}
	defer done()
	a.mu.Lock()
	secret := a.enrolling[name]
	n, ok := passwd.CheckCode(secret, code, time.Now(), 0)
	a.mu.Unlock()
	if secret == "" {
		return nil, ErrNoTwoFactor
	}
	if !ok {
		a.failure(addr)
		return nil, ErrWrong
	}
	codes, stored := passwd.NewRecoveryCodes()
	if err := a.engine.EditUser(name, func(u *api.User) error {
		u.TwoFactor, u.RecoveryCodes = &secret, &stored
		return nil
	}); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.enrolling, name)
	a.usedStep[name] = n
	return codes, nil
}

// DisableTwoFactor turns the second factor off. The user proves to have it.
func (a *Auth) DisableTwoFactor(addr, name, code string) error {
	done, err := a.try(addr)
	if err != nil {
		return err
	}
	defer done()
	u, _ := model.User(a.engine.View(), name)
	if model.Str(u.TwoFactor) == "" {
		return ErrNoTwoFactor
	}
	if !a.checkCode(u, code) {
		a.failure(addr)
		return ErrWrong
	}
	return a.ResetTwoFactor(name)
}

// ResetTwoFactor turns the second factor off without a code.
func (a *Auth) ResetTwoFactor(name string) error {
	return a.engine.EditUser(name, func(u *api.User) error {
		u.TwoFactor, u.RecoveryCodes = nil, nil
		return nil
	})
}

// ---- API tokens ----

// NewToken makes an API token. Only its hash is kept.
func (a *Auth) NewToken(user, name string, role *api.Role, days int) (token string, expires *time.Time, err error) {
	token = tokenPrefix + strings.ToLower(rand.Text()+rand.Text())
	t := api.Token{Name: name, Hash: model.Ptr(passwd.Digest(token)), Role: role}
	if days > 0 {
		expires = model.Ptr(time.Now().UTC().AddDate(0, 0, days).Truncate(time.Second))
		t.Expires = model.Ptr(expires.Format(time.RFC3339))
	}
	err = a.engine.EditUser(user, func(u *api.User) error {
		var list []api.Token
		if u.Tokens != nil {
			list = *u.Tokens
		}
		if slices.ContainsFunc(list, func(o api.Token) bool { return o.Name == name }) {
			return ErrTokenExists
		}
		list = append(slices.Clone(list), t)
		u.Tokens = &list
		return nil
	})
	return token, expires, err
}

// DeleteToken withdraws an API token.
func (a *Auth) DeleteToken(user, name string) error {
	return a.engine.EditUser(user, func(u *api.User) error {
		if u.Tokens == nil {
			return ErrNoToken
		}
		left := slices.DeleteFunc(slices.Clone(*u.Tokens), func(t api.Token) bool { return t.Name == name })
		if len(left) == len(*u.Tokens) {
			return ErrNoToken
		}
		u.Tokens = &left
		return nil
	})
}

// Status describes the users of the configuration, and those that outside
// services signed in.
func (a *Auth) Status() []api.UserStatus {
	c := a.engine.View()
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []api.UserStatus{}
	at := map[string]int{}
	add := func(s api.UserStatus, rights model.Rights) {
		s.Role = model.RoleFor(rights)
		if s.Groups == nil {
			s.Groups = []string{}
		}
		if t, ok := a.signedIn[s.Name]; ok {
			s.LastSignIn = &t
		}
		at[s.Name] = len(out)
		out = append(out, s)
	}
	for _, u := range c.Users {
		groups := model.GroupsOf(c, u.Name)
		s := api.UserStatus{Name: u.Name, Groups: groups, Password: model.Ptr(model.Str(u.Password) != ""), TwoFactor: model.Str(u.TwoFactor) != "", Tokens: []api.TokenStatus{}}
		if u.Tokens != nil {
			for _, t := range *u.Tokens {
				ts := api.TokenStatus{Name: t.Name, Role: t.Role}
				if end, err := time.Parse(time.RFC3339, model.Str(t.Expires)); err == nil {
					ts.Expires = &end
				}
				if used, ok := a.tokenUsed[u.Name+"/"+t.Name]; ok {
					ts.LastUsed = &used
				}
				s.Tokens = append(s.Tokens, ts)
			}
		}
		add(s, model.UserRights(c, u.Name, groups))
	}
	for _, s := range a.sessions {
		who, ok := s.caller(c)
		if !ok {
			continue
		}
		if _, seen := at[s.user]; !seen {
			provider := s.provider
			add(api.UserStatus{Name: s.user, Groups: s.groups, Source: &provider, Tokens: []api.TokenStatus{}}, who.Rights)
		}
		out[at[s.user]].Sessions++
	}
	return out
}

// HTTPStatus maps the errors of this package to answers of the API.
func HTTPStatus(err error) (int, bool) {
	for code, list := range map[int][]error{
		http.StatusTooManyRequests:     {ErrBlocked},
		http.StatusUnauthorized:        {ErrWrong, ErrCodeNeeded},
		http.StatusForbidden:           {ErrDisabled, ErrNotAllowed, ErrSetupCode},
		http.StatusConflict:            {ErrSetupDone, ErrNoTwoFactor, ErrTokenExists},
		http.StatusNotFound:            {ErrNoToken, ErrNoProvider, engine.ErrNoUser},
		http.StatusServiceUnavailable:  {ErrDirectory},
		http.StatusUnprocessableEntity: {passwd.ErrLength},
	} {
		for _, e := range list {
			if errors.Is(err, e) {
				return code, true
			}
		}
	}
	return 0, false
}
