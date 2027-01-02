package engine

import (
	"log/slog"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Gone is a container or virtual machine that was deleted together with its data.
type Gone struct{ UUID, Name string }

// Keeper is a Follower that cleans up what no longer belongs to anything.
type Keeper interface {
	// Kept gets the configuration that stays. Running also gets one that can still be
	// undone by itself, so nothing that cannot be made again may be deleted there.
	Kept(c model.Config)
}

// Eraser is a Follower that has data of containers and virtual machines.
type Eraser interface {
	// Erase deletes the data of gone for good. The commit that deleted them is confirmed.
	Erase(gone []Gone)
}

func workloads(c model.Config) []Gone {
	var out []Gone
	for _, x := range model.Containers(c) {
		out = append(out, Gone{model.Str(x.Uuid), x.Name})
	}
	for _, x := range model.Machines(c) {
		out = append(out, Gone{model.Str(x.Uuid), x.Name})
	}
	return out
}

// base is the configuration that is in force after a pending commit was undone.
// Without one, it is the running configuration.
func (e *Engine) base() model.Config {
	if e.state.Pending != nil {
		v, err := e.readVersion(e.state.Pending.Previous)
		if err == nil {
			return v.Config
		}
		slog.Error("the version before this commit is unreadable", "error", err)
	}
	return e.running.Config
}

// Base returns the configuration that returns when nobody confirms the last commit, or
// the running one.
func (e *Engine) Base() model.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return model.Clone(e.base())
}

// gone lists what base has, c does not have any more, and marks names by uuid.
func gone(base, c model.Config, marks []string) []Gone {
	if len(marks) == 0 {
		return nil
	}
	left := workloads(c)
	return slices.DeleteFunc(workloads(base), func(x Gone) bool {
		return x.UUID == "" || !slices.Contains(marks, x.UUID) || slices.ContainsFunc(left, func(y Gone) bool { return y.UUID == x.UUID })
	})
}

// marked finds the uuids of what next lacks and names calls by its name in the draft,
// or by the one in force.
func (e *Engine) marked(next model.Config, names []string) []string {
	var out []string
	left, before, base := workloads(next), workloads(e.draft.Config), workloads(e.base())
	for _, n := range names {
		for _, l := range [][]Gone{before, base} {
			i := slices.IndexFunc(l, func(x Gone) bool {
				return x.Name == n && x.UUID != "" && !slices.ContainsFunc(left, func(y Gone) bool { return y.UUID == x.UUID })
			})
			if i >= 0 {
				out = append(out, l[i].UUID)
				break
			}
		}
	}
	return out
}

// SetDraftAndData is SetDraft. names are the deleted containers and virtual machines
// whose data goes too, in place of those named earlier.
func (e *Engine) SetDraftAndData(revision int, c model.Config, names *[]string, guards ...Guard) (api.Draft, error) {
	return e.setDraft(revision, c, false, names, guards...)
}

// settle tells the followers that the running configuration stays, and what was deleted
// with its data.
func (e *Engine) settle(l []Gone) {
	c := model.Effective(e.running.Config)
	for _, f := range e.follow {
		if x, ok := f.(Keeper); ok {
			x.Kept(c)
		}
		if x, ok := f.(Eraser); ok && len(l) > 0 {
			x.Erase(l)
		}
	}
}

// Erased passes on that the other member of a cluster deleted the data of l.
func (e *Engine) Erased(l []Gone) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.Pending == nil && len(l) > 0 {
		e.settle(l)
	}
}
