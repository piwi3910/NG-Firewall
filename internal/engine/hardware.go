package engine

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// This file keeps settings out that the hardware of this machine cannot do.
//
// Only what is new is refused. A setting that is in force already, or that came
// with a backup of another machine or with an older version, stays and is
// shown as missing: a part can break or be unplugged, and that must neither
// block every other change nor drop settings without a word.

// lacks lists what c asks of hardware that is not there.
func (e *Engine) lacks(c model.Config) []api.Problem {
	if e.Lacks == nil {
		return nil
	}
	return e.Lacks(c)
}

func key(p api.Problem) string { return strings.Join(p.Path, "\x00") + "\x01" + p.Message }

func keysOf(l []api.Problem) []string {
	var out []string
	for _, p := range l {
		out = append(out, key(p))
	}
	return out
}

// judge parts what c lacks into what is new, which refuses c, and what may
// stay. A domain list that is gone but still named refuses c too. Known has the keys of what came with a loaded configuration.
func (e *Engine) judge(c model.Config, known []string) (refused, missing []api.Problem) {
	refused = model.LeftDomains(e.running.Config, c)
	all := e.lacks(c)
	if len(all) == 0 {
		return refused, nil
	}
	known = append(keysOf(e.lacks(e.running.Config)), known...)
	for _, p := range all {
		if slices.Contains(known, key(p)) {
			missing = append(missing, p)
		} else {
			refused = append(refused, p)
		}
	}
	return refused, missing
}

// Missing lists the settings of the running configuration that have no effect
// because this machine lacks the hardware.
func (e *Engine) Missing() []api.Problem {
	return e.lacks(e.View())
}

// Take is Change for a configuration that another firewall made, such as the
// central server or the other member of a cluster. One firewall without some
// hardware must not stop the others from getting the rest.
func (e *Engine) Take(ctx context.Context, user, comment string, confirm time.Duration, change func(c *model.Config) error) (api.Version, error) {
	return e.change(ctx, user, comment, confirm, false, change)
}

// some leaves an empty list out of an answer.
func some(l []api.Problem) *[]api.Problem {
	if len(l) == 0 {
		return nil
	}
	return &l
}
