package classify

import (
	"sync/atomic"

	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Names knows the names behind the numbers that packets carry. It follows the
// running configuration as an engine.Follower.
type Names struct{ catalog atomic.Pointer[apps.Catalog] }

// Prepare is part of engine.Follower.
func (n *Names) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (n *Names) Running(c model.Config) { n.catalog.Store(apps.New(model.OwnApps(c))) }

// Name returns the app with a number.
func (n *Names) Name(number uint32) string {
	c := n.catalog.Load()
	if c == nil || number == 0 || int(number) > len(c.Apps) {
		return ""
	}
	return c.Apps[number-1].Name
}
