package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
)

// Programs for AI agents can sign in through the browser of their user, with OAuth 2.1
// as the Model Context Protocol asks for. Each gets an API key of that user, which has
// the limits and can be withdrawn like any other, but no secret. Instead there are
// access tokens for an hour, and a refresh token that changes each time it is used.

// ErrGrant is returned for a code or refresh token that does not work.
var ErrGrant = errors.New("the code or refresh token is not valid any more. Sign in again")

const codeFor = 2 * time.Minute

// code waits for the program to fetch its tokens.
type code struct {
	user                string
	token               api.Token
	redirect, challenge string
	resource            string
	end                 time.Time
}

// Grant is what a program gets.
type Grant struct {
	Access, Refresh string
	Expires         time.Duration
	User, Key       string
}

// Authorize makes a code for the program t.Client, which then gets the key t of user.
func (a *Auth) Authorize(user string, t api.Token, redirect, challenge, resource string) (string, error) {
	u, ok := model.User(a.engine.View(), user)
	if !ok {
		return "", ErrNotAllowed
	}
	if slices.ContainsFunc(model.List(u.Tokens), func(o api.Token) bool { return o.Name == t.Name && model.Str(o.Client) != model.Str(t.Client) }) {
		return "", ErrTokenExists
	}
	s := secret("")
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keys.codes[passwd.Digest(s)] = code{user, t, redirect, challenge, resource, time.Now().Add(codeFor)}
	return s, nil
}

// Redeem gives tokens for a code. It works once.
func (a *Auth) Redeem(s, client, redirect, verifier, resource string) (Grant, error) {
	d := passwd.Digest(s)
	a.mu.Lock()
	x, ok := a.keys.codes[d]
	delete(a.keys.codes, d)
	a.mu.Unlock()
	sum := sha256.Sum256([]byte(verifier))
	if !ok || !time.Now().Before(x.end) || model.Str(x.token.Client) != client || x.redirect != redirect ||
		resource != "" && resource != x.resource || !equal(&x.challenge, base64.RawURLEncoding.EncodeToString(sum[:])) {
		return Grant{}, ErrGrant
	}
	// Somebody who signs in again with the same program goes on with the same key.
	err := a.engine.EditUser(x.user, func(u *api.User) error {
		list := slices.Clone(model.List(u.Tokens))
		i := slices.IndexFunc(list, func(t api.Token) bool { return t.Name == x.token.Name })
		switch {
		case i < 0:
			list = append(list, x.token)
		case model.Str(list[i].Client) != client:
			return ErrTokenExists
		default:
			x.token.Uuid = list[i].Uuid
			list[i] = x.token
		}
		u.Tokens = &list
		return nil
	})
	if err != nil {
		return Grant{}, err
	}
	u, t, ok := a.named(x.user, x.token.Name)
	if !ok {
		return Grant{}, ErrGrant
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keys.end(keyID(u, t))
	return a.keys.grant(u, t, ""), nil
}

func (a *Auth) named(user, key string) (api.User, api.Token, bool) {
	u, _ := model.User(a.engine.View(), user)
	l := model.List(u.Tokens)
	if i := slices.IndexFunc(l, func(t api.Token) bool { return t.Name == key }); i >= 0 {
		return u, l[i], true
	}
	return u, api.Token{}, false
}

// grant makes tokens for a key. The caller holds the lock.
func (k *keys) grant(u api.User, t api.Token, before string) Grant {
	g := Grant{Access: secret(accessStart), Refresh: secret(freshStart), Expires: accessFor, User: u.Name, Key: t.Name}
	id := keyID(u, t)
	k.passes[passwd.Digest(g.Access)] = pass{id, time.Now().Add(accessFor)}
	x := k.of(id)
	x.Refresh, x.Before, k.dirty = passwd.Digest(g.Refresh), before, true
	k.save() // the one before does not work any more, so this must not get lost
	return g
}

// end makes all tokens of a key useless. The caller holds the lock.
func (k *keys) end(id string) {
	for d, p := range k.passes {
		if p.key == id {
			delete(k.passes, d)
		}
	}
	if x := k.used[id]; x != nil {
		x.Refresh, x.Before, k.dirty = "", "", true
	}
	k.save()
}

// Refresh gives new tokens for a refresh token, which then no longer works. Somebody
// who comes with one from before has a copy, or the program does, so both lose access.
func (a *Auth) Refresh(s, client string) (Grant, error) {
	c, d := a.engine.View(), passwd.Digest(s)
	if !strings.HasPrefix(s, freshStart) {
		return Grant{}, ErrGrant
	}
	for _, u := range c.Users {
		for _, t := range model.List(u.Tokens) {
			if model.Str(t.Client) == "" || model.Str(t.Client) != client {
				continue
			}
			id := keyID(u, t)
			a.mu.Lock()
			x := a.keys.used[id]
			switch {
			case x == nil || x.Refresh == "" || !equal(&x.Refresh, d) && !equal(&x.Before, d):
				a.mu.Unlock()
				continue
			case !equal(&x.Refresh, d):
				a.keys.end(id)
				a.mu.Unlock()
				events.Publish("api-key", u.Name+"/"+t.Name, "A refresh token of "+t.Name+" of "+u.Name+" was used twice, so somebody may have copied it. The program has to sign in again")
				return Grant{}, ErrGrant
			case model.Off(u) || model.Bool(t.Disabled) || model.Ended(t.Expires):
				a.mu.Unlock()
				return Grant{}, ErrGrant
			}
			g := a.keys.grant(u, t, d)
			a.mu.Unlock()
			return g, nil
		}
	}
	return Grant{}, ErrGrant
}

// Revoke makes an access or refresh token useless, and the others of the same sign-in.
func (a *Auth) Revoke(s string) {
	d := passwd.Digest(s)
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, ok := a.keys.passes[d]; ok {
		a.keys.end(p.key)
		return
	}
	for id, x := range a.keys.used {
		if x.Refresh != "" && equal(&x.Refresh, d) {
			a.keys.end(id)
			return
		}
	}
}
