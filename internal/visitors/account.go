package visitors

import (
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// enrolTime is how long somebody may take to set up an authenticator app.
	enrolTime  = 10 * time.Minute
	maxPending = 1000
)

// errEnrol says that a page for the second factor was sent instead of a session.
var errEnrol = errors.New("a second factor is set up first")

var errNotYours = errors.New("nothing here is for you. Ask an administrator")

// pending is somebody whose password was right, but who needs a second factor. They
// reach nothing before they have it.
type pending struct {
	login   auth.Login
	t       target
	secret  string
	expires time.Time
}

func (v *visit) askEnrol(t target, l auth.Login) error {
	u, known := model.User(v.c, l.User)
	if !known {
		return errors.New("this account needs a second factor, which the firewall cannot keep for it. Ask an administrator to add you as a user of the firewall")
	}
	if model.Str(u.TwoFactor) != "" {
		return auth.ErrDisabled // it is asked for elsewhere, and never replaced here
	}
	secret, err := v.m.Auth.BeginTwoFactor(l.User)
	if err != nil {
		return err
	}
	id := rand.Text()
	p := pending{l, t, secret, time.Now().Add(enrolTime)}
	v.m.mu.Lock()
	full := len(v.m.pending) >= maxPending
	if !full {
		v.m.pending[digest(id)] = p
	}
	v.m.mu.Unlock()
	if full {
		return errors.New("too many people are signing in. Try again later")
	}
	http.SetCookie(v.w, cookie(enrolCookie, id, p.expires))
	v.showEnrol(http.StatusOK, p, "")
	return errEnrol
}

func (v *visit) showEnrol(status int, p pending, problem string) {
	x := view{target: p.t, Name: p.login.User, Secret: p.secret, Error: problem}
	issuer := hostName(cmp.Or(p.t.Host, v.r.Host))
	link := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + p.login.User, RawQuery: "secret=" + p.secret + "&issuer=" + url.PathEscape(issuer)}
	if c, err := qr.Encode(link.String(), qr.M); err == nil {
		x.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(c.PNG()))
	}
	v.show(status, x)
}

// enrol turns the second factor on with a first code, and signs in.
func (v *visit) enrol() {
	k := digest(cookieOf(v.r, enrolCookie))
	v.m.mu.Lock()
	p, ok := v.m.pending[k]
	v.m.mu.Unlock()
	if u, _ := model.User(v.c, p.login.User); !ok || time.Now().After(p.expires) || model.Str(u.TwoFactor) != "" {
		v.redirect(signIn + "?to=/")
		return
	}
	codes, err := v.m.Auth.EnableTwoFactor(address(v.r), p.login.User, strings.TrimSpace(v.r.PostFormValue("code")))
	if errors.Is(err, auth.ErrWrong) {
		v.showEnrol(http.StatusUnprocessableEntity, p, "This code is not correct. Wait for the next one, and check the time of your phone.")
		return
	} else if err != nil {
		v.showEnrol(http.StatusUnprocessableEntity, p, sentence(err))
		return
	}
	v.m.mu.Lock()
	delete(v.m.pending, k)
	v.m.mu.Unlock()
	http.SetCookie(v.w, cookie(enrolCookie, "", time.Time{}))
	v.m.Changed(p.login.User, address(v.r), "Turn on the second factor", nil)
	v.c = v.m.config()
	proof := v.m.Auth.Prove(p.login)
	who, ok := proof.Caller(v.c)
	err = auth.ErrDisabled
	if ok {
		_, err = v.open(proof, who)
	}
	v.log(p.t, p.login.User, err)
	if err != nil {
		v.show(http.StatusForbidden, view{target: p.t, Error: sentence(err)})
		return
	}
	// The page of the portal can ask for its content before anybody follows the link.
	if err := v.m.refresh(v.r.Context()); err != nil {
		slog.Error("the proxy does not know which visitors signed in", "error", err)
	}
	v.show(http.StatusOK, view{target: p.t, Codes: codes, Next: signIn + "?" + p.t.query()})
}

// local reports whether the firewall keeps the password of somebody.
func (v *visit) local(who auth.Caller) bool {
	u, _ := model.User(v.c, who.Name)
	return who.Provider == "" && model.Str(u.Password) != ""
}

// account shows what people can change about their own account.
func (v *visit) account() {
	who, _, ok := v.who()
	if !ok {
		v.redirect(signIn + "?" + target{To: "/"}.query())
		return
	}
	v.showAccount(http.StatusOK, who, "", "")
}

func (v *visit) showAccount(status int, who auth.Caller, problem, done string) {
	x := view{User: who.Name, Account: true, Error: problem, Done: done}
	if v.local(who) {
		x.Name = who.Name
	}
	v.show(status, x)
}

func (v *visit) change() {
	who, groups, ok := v.who()
	if !ok || !v.local(who) {
		v.redirect(signIn + "?" + target{To: "/"}.query())
		return
	}
	old, next := v.r.PostFormValue("old"), v.r.PostFormValue("new")
	err := errors.New("the two new passwords are not the same")
	if next == v.r.PostFormValue("again") {
		select {
		case v.m.checks <- struct{}{}:
		case <-v.r.Context().Done():
			return
		}
		if err = v.m.Auth.CheckPassword(address(v.r), who.Name, old); err == nil {
			err = v.m.Auth.SetPassword(who.Name, next)
		} else if errors.Is(err, auth.ErrWrong) {
			err = errors.New("the current password is not correct")
		}
		<-v.m.checks
		v.m.Changed(who.Name, address(v.r), "Change password", err)
	}
	if err != nil {
		v.showAccount(http.StatusUnprocessableEntity, who, sentence(err), "")
		return
	}
	// The change ended every session, so this browser gets a new one.
	v.c = v.m.config()
	proof := v.m.Auth.Prove(auth.Login{User: who.Name, Groups: groups})
	if who, ok = proof.Caller(v.c); !ok {
		v.redirect(signIn + "?to=/")
		return
	}
	if _, err := v.open(proof, who); err != nil {
		v.show(http.StatusServiceUnavailable, view{Error: sentence(err)})
		return
	}
	if err := v.m.refresh(v.r.Context()); err != nil {
		slog.Error("the proxy does not know which visitors signed in", "error", err)
	}
	v.showAccount(http.StatusOK, who, "", "Your password is changed. Other browsers are signed out.")
}
