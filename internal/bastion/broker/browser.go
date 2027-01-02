package broker

import (
	"crypto/rand"
	"errors"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	codeLife  = 5 * time.Minute
	maxCodes  = 1000
	maxWrong  = 10 // codes that somebody may get wrong in that time
	codeChars = "BCDFGHJKLMNPQRSTVWXZ"
)

// browser is an SSH program whose user signs in on the SSL VPN portal. The portal never
// shows a code by itself: whoever enters it has the program in front of them, or was
// tricked by somebody who has, which is why the portal says where the program is.
type browser struct {
	code, user, addr string
	until            time.Time
	in               *auth.Login // once the user is in
}

// wrongCodes counts what somebody got wrong.
type wrongCodes struct {
	n     int
	until time.Time
}

func newCode() string {
	b := make([]byte, 0, 9)
	for _, c := range randomBytes(8) {
		if len(b) == 4 {
			b = append(b, '-')
		}
		b = append(b, c)
	}
	return string(b)
}

// randomBytes returns n of codeChars, all as likely.
func randomBytes(n int) []byte {
	out := make([]byte, 0, n)
	for b := make([]byte, 1); len(out) < n; {
		_, _ = rand.Read(b) // it never fails
		if int(b[0]) < 256-256%len(codeChars) {
			out = append(out, codeChars[int(b[0])%len(codeChars)])
		}
	}
	return out
}

// browser answers the bastion. Everybody gets a code, so that it does not tell which
// users exist.
func (b *Broker) browser(q bastion.Browser) (bastion.Page, error) {
	c := b.config()
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, x := range b.codes {
		if now.After(x.until) {
			delete(b.codes, id)
		}
	}
	if q.ID != "" {
		x := b.codes[q.ID]
		if x == nil {
			return bastion.Page{Welcome: bastion.Welcome{Refused: "this code is too old. Connect again"}}, nil
		}
		if x.in == nil {
			return bastion.Page{}, nil
		}
		delete(b.codes, q.ID)
		t := rand.Text()
		b.tickets[t] = &ticket{login: *x.in, addr: x.addr, seen: now}
		return bastion.Page{Welcome: bastion.Welcome{Ticket: t, User: x.in.User, Groups: x.in.Groups}}, nil
	}
	if _, on := model.Portal(c); !on || len(b.codes) >= maxCodes {
		return bastion.Page{}, nil
	}
	link := "https://" + model.PortalHost(c) + "/?ssh"
	if !q.Start {
		return bastion.Page{Link: link}, nil
	}
	x := &browser{code: newCode(), user: q.User, addr: q.Address, until: now.Add(codeLife)}
	id := rand.Text()
	b.codes[id] = x
	return bastion.Page{Link: link, Code: x.code, ID: id}, nil
}

// Enter takes the code that an SSH program shows from somebody who signed in on the
// SSL VPN portal at addr, and returns where that program is. It lets the program in
// with confirm.
func (b *Broker) Enter(l auth.Login, addr, code string, confirm bool) (string, error) {
	code = strings.ToUpper(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, code))
	c := b.config()
	now := time.Now()
	b.mu.Lock()
	w := b.wrong[l.User]
	if now.After(w.until) {
		w = wrongCodes{until: now.Add(codeLife)}
	}
	if w.n >= maxWrong {
		b.mu.Unlock()
		return "", refuse("too many wrong codes. Try again in a few minutes")
	}
	var x *browser
	for _, o := range b.codes {
		// Only the user whose name the program gave, so that nobody gets in as
		// somebody else without noticing.
		if strings.ReplaceAll(o.code, "-", "") == code && strings.EqualFold(o.user, l.User) && o.in == nil && now.Before(o.until) {
			x = o
		}
	}
	if x == nil {
		w.n++
		b.wrong[l.User] = w
		b.mu.Unlock()
		return "", refuse("no SSH program waits with this code for %s. Use this name to connect, and enter the code within 5 minutes", l.User)
	}
	delete(b.wrong, l.User)
	b.mu.Unlock()
	if !confirm {
		return x.addr, nil
	}
	var err error
	if u, _ := model.User(c, l.User); l.Provider == "" && model.Bool(c.SignIn.RequireTwoFactor) && model.Str(u.TwoFactor) == "" {
		err = errSecondFactor
	} else if !model.MayUse(c, l.User, l.Groups, api.AccessBastion) {
		err = errors.New("you may not use the SSH bastion. Ask an administrator of the firewall")
	}
	b.record(l.User, x.addr, "Sign in to the SSH bastion", "browser at "+addr, err)
	if err != nil {
		return "", refuse("%s", err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	x.in = &l
	return x.addr, nil
}
