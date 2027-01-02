package central

import (
	"log/slog"
	"reflect"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// A server with earlier software sends NAT, routes and published services in
// lists of their own, and a firewall that was updated has records of them. Both
// are turned into what replaced those lists.

// older reports whether t has a part that is only read from earlier versions.
func older(t conf.Tree) bool {
	return hasOlder(schema.Root, t)
}

// hasOlder also looks inside, such as at a policy with what is now elsewhere.
func hasOlder(n *schema.Node, t conf.Tree) bool {
	return slices.ContainsFunc(n.Children, func(x *schema.Node) bool {
		switch v := t[x.JSON].(type) {
		case nil:
			return false
		case conf.Tree:
			return x.Legacy || x.Kind == schema.Object && hasOlder(x, v)
		case []any:
			return len(v) > 0 && x.Legacy || x.Kind == schema.Collection && slices.ContainsFunc(v, func(e any) bool { m, ok := e.(conf.Tree); return ok && hasOlder(x, m) })
		default:
			return x.Legacy && !unset(v)
		}
	})
}

func modern(enforced, defaults conf.Tree) (conf.Tree, conf.Tree, error) {
	one := func(t conf.Tree) (conf.Tree, error) {
		if !older(t) {
			return t, nil
		}
		c, err := conf.FromTree(t)
		if err != nil {
			return t, err
		}
		model.Modernize(&c)
		if t, err = conf.ToTree(c); err != nil {
			return t, err
		}
		return only(t), nil
	}
	e, err := one(enforced)
	if err != nil {
		return enforced, defaults, err
	}
	d, err := one(defaults)
	return e, d, err
}

// renew works out what placed means after stored, the configuration that it was
// placed in, took its new form.
func renew(stored model.Config, placed []Placed, b Bundle) ([]Placed, error) {
	whole, err := conf.ToTree(stored)
	if err != nil {
		return nil, err
	}
	// What the firewall has itself, first in the old form and then in the new.
	take(whole, placed)
	own, err := conf.FromTree(whole)
	if err != nil {
		return nil, err
	}
	with := model.Clone(stored)
	model.Modernize(&own)
	model.Modernize(&with)
	before, err := conf.ToTree(own)
	if err != nil {
		return nil, err
	}
	after, err := conf.ToTree(with)
	if err != nil {
		return nil, err
	}
	enforced, _, err := modern(b.Enforced, nil)
	if err != nil {
		return nil, err
	}
	touched := [][]string{{"policies"}, {"standards"}, {"serverPools"}, {"networkTranslations"}, {"addresses"}, {"services"}, {"webFirewall", "profiles"}, {"tenantRestrictions"}}
	out := slices.DeleteFunc(slices.Clone(placed), func(p Placed) bool {
		n := schema.Root.ByJSON(p.Path[0])
		return n == nil || n.Legacy || slices.ContainsFunc(touched, func(t []string) bool { return len(p.Path) > len(t) && slices.Equal(t, p.Path[:len(t)]) })
	})
	for _, path := range touched {
		n, had := follow(before, path)
		_, has := follow(after, path)
		_, must := follow(enforced, path)
		mine, _ := had[n.JSON].([]any)
		all, _ := has[n.JSON].([]any)
		wanted, _ := must[n.JSON].([]any)
		add := func(key string, value any) {
			p := Placed{Path: append(slices.Clone(path), key), Value: value, Enforced: index(n, wanted, key) >= 0}
			if i := index(n, mine, key); i >= 0 {
				if reflect.DeepEqual(mine[i], value) {
					return
				}
				p.Old, p.Index, p.After = mine[i], i, keyAt(n, mine, i-1)
			}
			out = append(out, p)
		}
		for i, e := range all {
			add(keyAt(n, all, i), e)
		}
		for i := range mine {
			if key := keyAt(n, mine, i); index(n, all, key) < 0 {
				add(key, nil)
			}
		}
	}
	return out, nil
}

// renewRecords brings the records of versions with the old form up to date.
func (c *client) renewRecords() {
	changed := false
	for i, r := range c.saved.Records {
		if !slices.ContainsFunc(r.Placed, func(p Placed) bool { n := schema.Root.ByJSON(p.Path[0]); return n != nil && n.Legacy }) {
			continue
		}
		stored, err := c.m.engine.Stored(r.Version)
		if err != nil {
			slog.Warn("a version from before the update is gone, and with it what the central server had in it", "version", r.Version, "error", err)
			continue
		}
		placed, err := renew(stored, r.Placed, c.heldB)
		if err != nil {
			slog.Error("cannot tell what the central server had in a version", "version", r.Version, "error", err)
			continue
		}
		c.saved.Records[i].Placed, changed = placed, true
	}
	if changed {
		c.save()
	}
}
