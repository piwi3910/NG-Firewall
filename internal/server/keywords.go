package server

import (
	"slices"
	"sync/atomic"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Keywords knows the words that policies put in the log.
type Keywords struct{ c atomic.Pointer[model.Config] }

// NewKeywords returns one that knows no words yet.
func NewKeywords() *Keywords {
	k := &Keywords{}
	k.c.Store(&model.Config{})
	return k
}

// Prepare does nothing. Words need no check.
func (k *Keywords) Prepare(model.Config) error { return nil }

// Running takes over c, the running configuration. It comes from the engine, so
// a policy that was made to find something has its word from the start.
func (k *Keywords) Running(c model.Config) { k.c.Store(&c) }

// Of finds the word for a log entry. Without a policy it is that of the zones.
// Traffic that leaves on no interface is for the firewall itself.
func (k *Keywords) Of(policy, in, out string) string {
	c := *k.c.Load()
	zone := func(iface string) string {
		for _, z := range c.Zones {
			if slices.Contains(z.Interfaces, iface) {
				return z.Name
			}
		}
		return ""
	}
	to := model.Firewall
	if out != "" {
		to = zone(out)
	}
	return model.KeywordOf(c, policy, zone(in), to)
}
