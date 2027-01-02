package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io/fs"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// API keys belong to a user, and never allow more than that user may do. Their
// limits are in the configuration next to the user. How much they are used, and
// what programs that signed in with OAuth need to come back, is in a file of its own,
// because that changes all the time and is no setting.

var (
	// ErrSource is returned for an API key from an address that it is not for.
	ErrSource = errors.New("this API key may not be used from your address")
	// ErrRate is returned when an API key sends more than it may.
	ErrRate = errors.New("this API key sent more requests than it may. Wait a little")
	// ErrNoSecret is returned when the key of an OAuth client should get a secret.
	ErrNoSecret = errors.New("this program signed in with OAuth, so its key has no secret. Withdraw it, and let the program sign in again")
)

const (
	warnBefore  = 7 * 24 * time.Hour // the end of a key
	saveEvery   = time.Minute
	refusalGap  = 10 * time.Minute // between notes about refusals of the same key
	accessFor   = time.Hour
	accessStart = "kvgaccess_"
	freshStart  = "kvgrefresh_"
)

// use is what the file has for a key.
type use struct {
	Last     time.Time `json:"last,omitzero"`
	Address  string    `json:"address,omitempty"`
	Requests int64     `json:"requests,omitempty"`
	Warned   string    `json:"warned,omitempty"` // the end that somebody was warned of
	// Refresh and Before are the hashes of the newest refresh token and the one it replaced.
	Refresh string `json:"refresh,omitempty"`
	Before  string `json:"before,omitempty"`
}

type bucket struct {
	left float64
	at   time.Time
}

// pass is an access token of OAuth. They end with the service, and clients get new ones.
type pass struct {
	key string
	end time.Time
}

// keys is guarded by the lock of Auth.
type keys struct {
	file    string
	used    map[string]*use
	buckets map[string]bucket
	refused map[string]time.Time
	passes  map[string]pass
	codes   map[string]code
	dirty   bool
	saved   time.Time
}

func newKeys() keys {
	return keys{used: map[string]*use{}, buckets: map[string]bucket{}, refused: map[string]time.Time{}, passes: map[string]pass{}, codes: map[string]code{}}
}

func (k *keys) of(id string) *use {
	u := k.used[id]
	if u == nil {
		u = &use{}
		k.used[id] = u
	}
	return u
}

// keyID tells keys apart, also after the user or the key got another name.
func keyID(u api.User, t api.Token) string {
	if id := model.Str(t.Uuid); id != "" {
		return id
	}
	return u.Name + "/" + t.Name
}

func isKey(token string) bool {
	return strings.HasPrefix(token, tokenPrefix) || strings.HasPrefix(token, oldPrefix) || strings.HasPrefix(token, accessStart)
}

func equal(stored *string, digest string) bool {
	return subtle.ConstantTimeCompare([]byte(model.Str(stored)), []byte(digest)) == 1
}

// key finds the key that token is for, if it works now.
func (a *Auth) key(c model.Config, token string) (Caller, api.Token, bool) {
	digest, granted := passwd.Digest(token), ""
	if strings.HasPrefix(token, accessStart) {
		a.mu.Lock()
		p, ok := a.keys.passes[digest]
		a.mu.Unlock()
		if !ok || !time.Now().Before(p.end) {
			return Caller{}, api.Token{}, false
		}
		granted = p.key
	}
	for _, u := range c.Users {
		if model.Off(u) {
			continue
		}
		for _, t := range model.List(u.Tokens) {
			if granted != "" {
				if model.Str(t.Client) == "" || keyID(u, t) != granted {
					continue
				}
			} else if !equal(t.Hash, digest) && (!equal(t.PreviousHash, digest) || model.Str(t.PreviousUntil) == "" || model.Ended(t.PreviousUntil)) {
				continue
			}
			if model.Bool(t.Disabled) || model.Ended(t.Expires) {
				return Caller{}, api.Token{}, false
			}
			return callerOf(c, u, t), t, true
		}
	}
	return Caller{}, api.Token{}, false
}

// callerOf works out what a key may do. Limited keys lose the rights to everything
// that the limits do not cover, so a new operation is closed to them until somebody
// says otherwise.
func callerOf(c model.Config, u api.User, t api.Token) Caller {
	out := Caller{Name: u.Name, Token: t.Name, Rights: model.UserRights(c, u.Name, model.GroupsOf(c, u.Name)), OnlyMCP: model.Str(t.Client) != ""}
	if end, err := time.Parse(time.RFC3339, model.Str(t.Expires)); err == nil {
		out.Expires = end
	}
	if t.Role != nil {
		out.Rights &= model.RightsOf(t.Role)
	}
	out.Ceiling = out.Rights
	if sections := model.List(t.Sections); len(sections) > 0 {
		out.Sections = sections
		keep := model.Read | model.Metrics | model.Propose | model.Configure
		if slices.Contains(sections, "addresses") {
			keep |= model.Objects
		}
		out.Rights &= keep
	}
	if model.Bool(t.Approval) {
		out.Approval = true
		out.Rights &= model.Read | model.Metrics | model.Propose
	}
	return out
}

// Use is Lookup for a request from addr. It counts the request, and returns an error
// when the key is not for this address or sends too much.
func (a *Auth) Use(token, addr string) (Caller, error) {
	if !isKey(token) {
		who, ok := a.Lookup(token)
		if !ok {
			return Caller{}, ErrWrong
		}
		return who, nil
	}
	c := a.engine.View()
	who, t, ok := a.key(c, token)
	if !ok {
		return Caller{}, ErrWrong
	}
	u, _ := model.User(c, who.Name)
	id := keyID(u, t)
	if !model.SourceAllowed(c, model.List(t.Sources), addr) {
		a.refuse(id, who, addr, "from "+addr+", which it is not for. Somebody may have copied it")
		return who, ErrSource
	}
	now := time.Now()
	a.mu.Lock()
	most := model.Int(t.RequestsPerMinute)
	if most > 0 && !a.keys.take(id, most, now) {
		a.mu.Unlock()
		a.refuse(id, who, addr, "more often than it may")
		return who, ErrRate
	}
	x := a.keys.of(id)
	x.Last, x.Address = now.UTC(), addr
	x.Requests++
	a.keys.dirty = true
	a.mu.Unlock()
	return who, nil
}

// take reports whether another request fits. A program can send what it may send in a
// minute at once, and then goes on at that pace.
func (k *keys) take(id string, most int, now time.Time) bool {
	b, ok := k.buckets[id]
	if !ok {
		b = bucket{float64(most), now}
	}
	b.left = math.Min(float64(most), b.left+now.Sub(b.at).Minutes()*float64(most))
	b.at = now
	fits := b.left >= 1
	if fits {
		b.left--
	}
	k.buckets[id] = b
	return fits
}

// refuse tells about a key that was used in a way that it may not, now and then.
func (a *Auth) refuse(id string, who Caller, addr, how string) {
	a.mu.Lock()
	again := time.Since(a.keys.refused[id+how]) < refusalGap
	if !again {
		a.keys.refused[id+how] = time.Now()
	}
	a.mu.Unlock()
	if !again {
		events.Publish("api-key", who.Name+"/"+who.Token, "The API key "+who.Token+" of "+who.Name+" was used "+how)
	}
}

// KeepKeys stores how keys are used in a file, and begins with what it has.
func (a *Auth) KeepKeys(file string) {
	used := map[string]*use{}
	if err := store.ReadJSON(file, &used); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the use of API keys is unreadable", "error", err)
		used = map[string]*use{}
	}
	for id, u := range used {
		if u == nil {
			delete(used, id)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keys.file, a.keys.used = file, used
}

// SaveKeys writes what KeepKeys reads.
func (a *Auth) SaveKeys() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keys.save()
}

func (k *keys) save() {
	if !k.dirty || k.file == "" {
		return
	}
	if err := store.WriteJSON(k.file, k.used); err != nil {
		slog.Error("the use of API keys cannot be saved", "error", err)
		return
	}
	k.dirty, k.saved = false, time.Now()
}

// sweepKeys forgets what belongs to keys that are gone, and warns of those that end.
func (a *Auth) sweepKeys(c model.Config) {
	now := time.Now()
	type ending struct{ name, text string }
	var soon []ending
	have := map[string]bool{}
	a.mu.Lock()
	for _, u := range c.Users {
		for _, t := range model.List(u.Tokens) {
			id := keyID(u, t)
			have[id] = true
			end, err := time.Parse(time.RFC3339, model.Str(t.Expires))
			if err != nil || model.Bool(t.Disabled) || model.Off(u) || end.Sub(now) > warnBefore || !now.Before(end) || a.keys.of(id).Warned == *t.Expires {
				continue
			}
			a.keys.of(id).Warned, a.keys.dirty = *t.Expires, true
			soon = append(soon, ending{u.Name + "/" + t.Name, "The API key " + t.Name + " of " + u.Name + " ends on " + end.Format("2006-01-02 15:04 MST") + ". Programs that use it stop working then"})
		}
	}
	for id := range a.keys.used {
		if !have[id] {
			delete(a.keys.used, id)
			delete(a.keys.buckets, id)
			a.keys.dirty = true
		}
	}
	for d, p := range a.keys.passes {
		if !have[p.key] || !now.Before(p.end) {
			delete(a.keys.passes, d)
		}
	}
	for k, x := range a.keys.codes {
		if !now.Before(x.end) {
			delete(a.keys.codes, k)
		}
	}
	for id, at := range a.keys.refused {
		if now.Sub(at) > refusalGap {
			delete(a.keys.refused, id)
		}
	}
	if now.Sub(a.keys.saved) > saveEvery {
		a.keys.save()
	}
	a.mu.Unlock()
	for _, e := range soon {
		events.Publish("api-key", e.name, e.text)
	}
}

// Secret makes a secret that programs can find in files by its beginning.
func secret(start string) string { return start + strings.ToLower(rand.Text()+rand.Text()) }

// editKey changes the key name of user.
func (a *Auth) editKey(user, name string, change func(t *api.Token) error) error {
	return a.engine.EditUser(user, func(u *api.User) error {
		list := slices.Clone(model.List(u.Tokens))
		i := slices.IndexFunc(list, func(t api.Token) bool { return t.Name == name })
		if i < 0 {
			return ErrNoToken
		}
		if err := change(&list[i]); err != nil {
			return err
		}
		u.Tokens = &list
		return nil
	})
}

func (a *Auth) addKey(user string, t api.Token) error {
	return a.engine.EditUser(user, func(u *api.User) error {
		list := slices.Clone(model.List(u.Tokens))
		if slices.ContainsFunc(list, func(o api.Token) bool { return o.Name == t.Name }) {
			return ErrTokenExists
		}
		list = append(list, t)
		u.Tokens = &list
		return nil
	})
}

// NewToken makes an API key with the limits in t. Only its hash is kept.
func (a *Auth) NewToken(user string, t api.Token) (token string, err error) {
	token = secret(tokenPrefix)
	t.Hash, t.Client = model.Ptr(passwd.Digest(token)), nil
	return token, a.addKey(user, t)
}

// LimitToken gives an API key other limits.
func (a *Auth) LimitToken(user, name string, to api.Token) error {
	return a.editKey(user, name, func(t *api.Token) error {
		t.Description, t.Role, t.Approval, t.Sections, t.Sources = to.Description, to.Role, to.Approval, to.Sections, to.Sources
		t.RequestsPerMinute, t.Expires, t.Disabled = to.RequestsPerMinute, to.Expires, to.Disabled
		return nil
	})
}

// RotateToken gives an API key another secret. The old one works for grace.
func (a *Auth) RotateToken(user, name string, grace time.Duration) (token string, expires *string, err error) {
	token = secret(tokenPrefix)
	err = a.editKey(user, name, func(t *api.Token) error {
		if model.Str(t.Client) != "" {
			return ErrNoSecret
		}
		t.PreviousHash, t.PreviousUntil = nil, nil
		if grace > 0 {
			t.PreviousHash, t.PreviousUntil = t.Hash, model.Ptr(time.Now().UTC().Add(grace).Format(time.RFC3339))
		}
		t.Hash, expires = model.Ptr(passwd.Digest(token)), t.Expires
		return nil
	})
	return token, expires, err
}

// DeleteToken withdraws an API key.
func (a *Auth) DeleteToken(user, name string) error {
	return a.engine.EditUser(user, func(u *api.User) error {
		left := slices.DeleteFunc(slices.Clone(model.List(u.Tokens)), func(t api.Token) bool { return t.Name == name })
		if len(left) == len(model.List(u.Tokens)) {
			return ErrNoToken
		}
		u.Tokens = &left
		return nil
	})
}

// status describes a key. The caller holds the lock of Auth.
func (k *keys) status(u api.User, t api.Token) api.TokenStatus {
	out := api.TokenStatus{
		Name: t.Name, Role: t.Role, Description: t.Description, Approval: t.Approval, Sections: t.Sections, Sources: t.Sources,
		RequestsPerMinute: t.RequestsPerMinute, Disabled: t.Disabled, Client: t.Client,
	}
	if end, err := time.Parse(time.RFC3339, model.Str(t.Expires)); err == nil {
		out.Expires = &end
	}
	if end, err := time.Parse(time.RFC3339, model.Str(t.PreviousUntil)); err == nil && time.Now().Before(end) {
		out.PreviousUntil = &end
	}
	if x := k.used[keyID(u, t)]; x != nil && x.Requests > 0 {
		out.LastUsed, out.LastAddress, out.Requests = &x.Last, &x.Address, &x.Requests
	}
	return out
}
