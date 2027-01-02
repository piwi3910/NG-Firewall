// Package review looks at a configuration for what is not safe, and for
// policies that can go or could be better.
package review

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// keepGone is how long the use of a policy stays on record after it left. It
// can come back when a commit is not confirmed.
const keepGone = 30 * 24 * time.Hour

// A clock that was never set is before this.
var clockSet = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// Use is how much a policy was used.
type Use struct {
	Total int64     `json:"total,omitempty"`
	Last  time.Time `json:"last,omitzero"`
	// Since is when the policy got the conditions it has now.
	Since time.Time `json:"since"`
	Print string    `json:"print"`
	// Counted is whether a counter for it was ever seen. The rules cannot count
	// the matches of each policy.
	Counted bool      `json:"counted,omitempty"`
	Gone    time.Time `json:"gone,omitzero"`
}

type record struct {
	// Seen are the counters as they were read last, by where they are.
	Seen     map[string]map[string]int64 `json:"seen"`
	Policies map[string]*Use             `json:"policies"`
}

// Usage remembers how much policies are used. The counters in the kernel start
// again with each commit, so it adds up what they say. It is a follower of the
// engine.
type Usage struct {
	path    string
	loading sync.Mutex // held while the counters start again
	mu      sync.Mutex
	r       record
	shared  map[string]int64 // when each policy was last used, for the other member of a cluster
	now     func() time.Time
}

// OpenUsage continues with what is in path.
func OpenUsage(path string) *Usage {
	u := &Usage{path: path, now: time.Now}
	if err := store.ReadJSON(path, &u.r); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the use of policies is unreadable and starts again", "error", err)
		u.r = record{}
	}
	if u.r.Policies == nil {
		u.r.Policies = map[string]*Use{}
	}
	if u.r.Seen == nil {
		u.r.Seen = map[string]map[string]int64{}
	}
	u.share()
	return u
}

// Prepare is part of engine.Follower.
func (u *Usage) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (u *Usage) Running(model.Config) {}

// Entered is part of engine.Entered.
func (u *Usage) Entered(c model.Config) {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	here := map[string]string{}
	for _, p := range model.WithSets(c).Policies {
		p.Description, p.Log, p.LogKeyword, p.Uuid = nil, nil, nil, nil
		name := p.Name
		p.Name = ""
		b, _ := json.Marshal(p)
		h := sha256.Sum256(b)
		here[name] = hex.EncodeToString(h[:8])
	}
	var left []string
	for name, x := range u.r.Policies {
		if _, ok := here[name]; !ok && x.Gone.IsZero() {
			left = append(left, name)
		}
	}
	slices.Sort(left)
	for name, print := range here {
		x := u.r.Policies[name]
		if x == nil {
			x = &Use{Since: now, Print: print}
			// With another name but the same conditions, it was renamed.
			if i := slices.IndexFunc(left, func(o string) bool { return u.r.Policies[o].Print == print }); i >= 0 {
				x = u.r.Policies[left[i]]
				delete(u.r.Policies, left[i])
				left = slices.Delete(left, i, i+1)
			}
			u.r.Policies[name] = x
		}
		if x.Print != print {
			x.Since, x.Print, x.Counted = now, print, false
		}
		x.Gone = time.Time{}
	}
	for _, name := range left {
		u.r.Policies[name].Gone = now
	}
	maps.DeleteFunc(u.r.Policies, func(_ string, x *Use) bool { return !x.Gone.IsZero() && now.Sub(x.Gone) > keepGone })
}

// Sample adds what the counters of one source say now, by policy.
func (u *Usage) Sample(source string, counts map[string]int64) {
	u.loading.Lock()
	defer u.loading.Unlock()
	u.sample(source, counts)
}

// Read is Sample for counters that Restart starts again. It reads them while
// nothing can restart them, so no match counts twice.
func (u *Usage) Read(source string, read func() (map[string]int64, error)) error {
	u.loading.Lock()
	defer u.loading.Unlock()
	counts, err := read()
	if err == nil {
		u.sample(source, counts)
	}
	return err
}

func (u *Usage) sample(source string, counts map[string]int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	seen := u.r.Seen[source]
	next := map[string]int64{}
	for name, n := range counts {
		more := n
		if old := seen[name]; n >= old {
			more -= old // otherwise it started again
		}
		next[name] = n
		x := u.r.Policies[name]
		if x == nil {
			continue
		}
		x.Counted = true
		if more > 0 {
			x.Total += more
			x.Last = now
		}
	}
	u.r.Seen[source] = next
}

// Restart runs before counters start again, with what they say until then. The
// function it returns must be called after that, and whether they did.
func (u *Usage) Restart(source string, counts map[string]int64) (done func(bool)) {
	u.loading.Lock()
	if counts != nil {
		u.sample(source, counts)
	}
	return func(ok bool) {
		if ok {
			u.mu.Lock()
			u.r.Seen[source] = nil
			u.mu.Unlock()
		}
		u.loading.Unlock()
	}
}

// Of tells how much each policy was used. The policies of rule sets have a name
// like APPLYING.RULE.
func (u *Usage) Of() map[string]Use {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	out := map[string]Use{}
	for name, x := range u.r.Policies {
		if !x.Gone.IsZero() {
			continue
		}
		for _, t := range []*time.Time{&x.Since, &x.Last} {
			if !t.IsZero() && (t.Before(clockSet) || t.After(now.Add(time.Hour))) {
				*t = now // the clock was wrong
			}
		}
		out[name] = *x
	}
	return out
}

// Save writes what is new to disk.
func (u *Usage) Save() {
	u.loading.Lock()
	defer u.loading.Unlock()
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := store.WriteJSON(u.path, u.r); err != nil {
		slog.Error("the use of policies is not saved", "error", err)
	}
	u.share()
}

func (u *Usage) share() {
	u.shared = map[string]int64{}
	for name, x := range u.r.Policies {
		if x.Gone.IsZero() && !x.Last.IsZero() {
			u.shared[name] = x.Last.Unix()
		}
	}
}

// Digest tells the members of a cluster whether they know the same.
func (u *Usage) Digest() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	b, _ := json.Marshal(u.shared)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Export returns when each policy was last used, in seconds since 1970.
func (u *Usage) Export() map[string]int64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return maps.Clone(u.shared)
}

// Import takes over when the other member of a cluster last used a policy.
func (u *Usage) Import(in map[string]int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for name, at := range in {
		if x := u.r.Policies[name]; x != nil && at > x.Last.Unix() {
			x.Last = time.Unix(at, 0)
		}
		if _, ok := u.r.Policies[name]; ok {
			u.shared[name] = max(u.shared[name], at)
		}
	}
}

// CounterPrefix comes before the name of a policy in the names of counters.
const CounterPrefix = "policy_"

// Policies takes the counters of policies out of all counters.
func Policies(all map[string]int64) map[string]int64 {
	out := map[string]int64{}
	for k, n := range all {
		if name, ok := strings.CutPrefix(k, CounterPrefix); ok {
			out[name] = n
		}
	}
	return out
}
