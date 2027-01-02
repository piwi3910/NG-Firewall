package assistant

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
)

// What follows is also for programs and AI agents that come from outside, through the
// API and the MCP server.

// Plan works out what commands do to c: the changes, what deserves a look, and whether
// they touch who gets in or where data goes. It refuses commands that cannot be a
// proposal, such as those with a secret.
func Plan(c model.Config, commands []string) ([]api.Change, []string, []api.ProposalTouches, error) {
	return plan(c, commands)
}

// Show returns the commands that build the part of c at path, without secrets.
func Show(c model.Config, path string) ([]string, error) { return commands(c, path) }

// Describe explains the settings at path.
func Describe(path string) (string, error) { return describe(path) }

// Plain takes out characters that are not seen, or that could control a terminal.
func Plain(s string) string { return plain(s) }

// Data wraps what the firewall says for a model, so that it cannot be taken for
// anything else.
func Data(v any) (string, error) { return data(v) }

// Commands are what Commit does.
type Commands struct {
	List []string
	// Shown is what somebody approved. Nothing else is committed then, and no secrets.
	// Without it, the commands do whatever they do now.
	Shown []api.Change
}

// Fits reports whether the commands still do to c what was shown.
func (x Commands) Fits(c model.Config) bool {
	next, err := apply(c, x.List)
	return err == nil && same(model.Diff(c, next), x.Shown)
}

// Commit runs commands on the running configuration and commits the result, without
// the other edits in the draft. guard sees the change first.
func Commit(ctx context.Context, e *engine.Engine, x Commands, user, comment string, confirm time.Duration, guard engine.Guard) (api.Version, error) {
	for _, s := range x.List {
		if strings.Contains(s, model.SecretMask) {
			return api.Version{}, ErrOutdated // something in it became a secret, see keep
		}
	}
	first := true
	var made model.Config
	return e.Change(ctx, user, comment, confirm, func(now *model.Config) error {
		next, err := apply(*now, x.List)
		if err != nil {
			if first && x.Shown != nil {
				return fmt.Errorf("%w (%v)", ErrOutdated, err)
			}
			return err
		}
		changes := model.Diff(*now, next)
		if x.Shown != nil {
			if err := allowed(changes); err != nil {
				return err
			}
		}
		// The second time is for the draft, which can have other edits.
		if first {
			if x.Shown != nil && !same(changes, x.Shown) {
				return ErrOutdated
			}
			// Something else can have closed the other ways in since.
			if review.LocksOut(*now, next) {
				if x.Shown == nil {
					return errLocksOut
				}
				return fmt.Errorf("%w (%v)", ErrOutdated, errLocksOut)
			}
			if err := guard(*now, next); err != nil {
				return err
			}
		} else {
			// Another key in the draft would replace this one at the next commit.
			model.TakeSecrets(&next, made)
		}
		model.MakeSecrets(&next)
		if first {
			made, first = model.Clone(next), false
		}
		*now = next
		return nil
	})
}
