package engine

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Guard sees a change before it is made and can refuse it.
type Guard func(old, next model.Config) error

func ask(guards []Guard, old, next model.Config) error {
	for _, g := range guards {
		if err := g(old, next); err != nil {
			return err
		}
	}
	return nil
}

// Identities knows which user is behind an address. Whoever learns that, such
// as the VPN, reports it there.
func (e *Engine) Identities() *identity.Manager { return e.identities }

// View returns the configuration in force without copying it. Do not change it.
func (e *Engine) View() model.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running.Config
}

// Effective returns the running configuration as the features see it, with the
// address plan filled in. Changes start from View or Running instead.
func (e *Engine) Effective() model.Config { return e.effective(e.View()) }

// Filler is a Follower that knows something a configuration leaves open, such as the
// servers behind a service in a Kubernetes cluster. Those change without a commit.
type Filler interface {
	// Fill returns c with that put in. It must not change what c refers to, and
	// nothing happens when it gets what it returned.
	Fill(c model.Config) model.Config
}

// effective returns c as the features see it now.
func (e *Engine) effective(c model.Config) model.Config {
	for _, f := range e.follow {
		if x, ok := f.(Filler); ok {
			c = x.Fill(c)
		}
	}
	return model.Effective(c)
}

// Refill puts in force what a Filler knows now. Nothing changes if the result is not
// valid. tell also lets the followers know, which more than other servers needs, such as
// new websites and certificates.
func (e *Engine) Refill(ctx context.Context, tell bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, err := e.check(ctx, e.running.Config)
	if err != nil {
		return err
	}
	err = e.sys.ApplyFiles(ctx, r)
	e.setFault(err)
	if tell {
		e.tell()
	}
	return err
}

// resolve finds the current contents of all objects, and the addresses of the
// users in policies.
func (e *Engine) resolve(c model.Config) objects.Contents {
	out := e.objects.Resolve(c)
	for _, p := range model.UserPolicies(c) {
		out[render.PolicyUsers(p.Name)] = e.identities.Resolve(c, p)
	}
	return out
}

// Contents returns the current contents of the objects of c and the addresses
// of the users in its policies, as the rules see them.
func (e *Engine) Contents(c model.Config) objects.Contents { return e.resolve(e.effective(c)) }

// hashPasswords replaces passwords that someone typed by their hashes.
func hashPasswords(c *model.Config) (changed bool, err error) {
	for i := range c.Users {
		u := &c.Users[i]
		if s := model.Str(u.Password); s != "" && !passwd.IsHash(s) {
			h, err := passwd.Hash(s)
			if err != nil {
				return changed, Problems{{Path: []string{"users", u.Name, "password"}, Message: err.Error()}}
			}
			u.Password, changed = &h, true
		}
	}
	return changed, nil
}

// EditUsers changes passwords, second factors and tokens. Unlike other
// settings they are not versioned: a change works at once and stays when an
// earlier version returns. change runs on the running configuration first, and
// only its error there counts; then on every other copy that can come back.
func (e *Engine) EditUsers(change func(users *[]api.User) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Somebody can have another name in the draft or in the version before.
	var made model.Config
	edit := func(c model.Config) (model.Config, error) {
		return inDraft(e.running.Config, made, c, func(c *model.Config) error { return sameUsers(e.running.Config.Users, &c.Users, change) })
	}
	run := e.running
	var err error
	if run.Config, err = edit(run.Config); err != nil {
		return err
	}
	made = run.Config
	inFile := run.Config
	var prev *version
	if e.state.Pending != nil {
		p, err := e.readVersion(e.state.Pending.Previous)
		if err != nil {
			return err
		}
		if c, err := edit(p.Config); err == nil {
			p.Config = c
		}
		prev, inFile = &p, p.Config
	}
	d := e.draft.Config
	if c, err := edit(d); err == nil {
		d = c
	}
	// The file goes first: after a crash in between, the start takes it over.
	if err := e.writeFile(inFile); err != nil {
		return err
	}
	if prev != nil {
		if err := e.writeVersion(*prev); err != nil {
			return err
		}
	}
	if err := e.writeVersion(run); err != nil {
		return err
	}
	e.running = run
	return e.saveDraft(d)
}

// sameUsers calls change without showing it others that have the name of a user who is
// running now, such as in a draft that deleted that user and made another one.
func sameUsers(running []api.User, users *[]api.User, change func(users *[]api.User) error) error {
	const hidden = "?" // not what model.Meanwhile uses
	for i, u := range *users {
		if slices.ContainsFunc(running, func(r api.User) bool { return r.Name == u.Name && model.Str(r.Uuid) != model.Str(u.Uuid) }) {
			(*users)[i].Name = hidden + u.Name
		}
	}
	if err := change(users); err != nil {
		return err
	}
	has := func(name string) bool {
		return slices.ContainsFunc(*users, func(u api.User) bool { return u.Name == name })
	}
	*users = slices.DeleteFunc(*users, func(u api.User) bool {
		name, ok := strings.CutPrefix(u.Name, hidden)
		return ok && has(name) // change made one of that name
	})
	for i := range *users {
		(*users)[i].Name = strings.TrimPrefix((*users)[i].Name, hidden)
	}
	return nil
}

// ErrNoUser is returned for a user who is not in the running configuration.
var ErrNoUser = errors.New("there is no such user in the running configuration")

// EditUser changes the credentials of one user.
func (e *Engine) EditUser(name string, change func(u *api.User) error) error {
	return e.EditUsers(func(users *[]api.User) error {
		i := slices.IndexFunc(*users, func(u api.User) bool { return u.Name == name })
		if i < 0 {
			return ErrNoUser
		}
		return change(&(*users)[i])
	})
}
