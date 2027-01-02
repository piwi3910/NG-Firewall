package review

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestUsage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	u := OpenUsage(path)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	u.now = func() time.Time { return at }
	day := func() { at = at.Add(24 * time.Hour) }
	c := model.Config{Policies: []api.Policy{{Name: "web", From: "a", To: "b", Action: api.PolicyActionAllow}, {Name: "old", From: "b", To: "a", Action: api.PolicyActionAllow}}}
	first := at
	u.Entered(c)
	u.Sample("nft", map[string]int64{"web": 5})
	u.Sample("nft", map[string]int64{"web": 5})
	if x := u.Of()["web"]; x.Total != 5 || !x.Last.Equal(at) {
		t.Fatalf("%+v", x)
	}
	day()
	// A commit: the counters start again, and one more connection came before that.
	u.Restart("nft", map[string]int64{"web": 6})(true)
	u.Sample("nft", map[string]int64{"web": 6, "old": 0})
	u.Restart("nft", map[string]int64{"web": 7})(false) // a commit that failed
	u.Sample("nft", map[string]int64{"web": 7})
	u.Sample("nft", map[string]int64{"web": 2}) // started again without us
	if x := u.Of()["web"]; x.Total != 15 {
		t.Errorf("%+v", x)
	}
	if x := u.Of()["old"]; !x.Last.IsZero() || !x.Since.Equal(first) {
		t.Errorf("%+v", x)
	}
	u.Save()
	u = OpenUsage(path)
	u.now = func() time.Time { return at }
	// A new name keeps the record. New conditions start the time again, but a comment does not.
	c.Policies[0].Name, c.Policies[0].Description = "sites", model.Ptr("Websites")
	c.Policies[1].To = "c"
	u.Entered(c)
	x := u.Of()
	if x["sites"].Total != 15 || !x["sites"].Since.Equal(first) || !x["old"].Since.Equal(at) || len(x) != 2 {
		t.Errorf("%+v", x)
	}
	// A policy that comes back, because a commit was not confirmed.
	less := model.Clone(c)
	less.Policies = less.Policies[1:]
	u.Entered(less)
	if len(u.Of()) != 1 {
		t.Error("a deleted policy still shows")
	}
	u.Entered(c)
	if u.Of()["sites"].Total != 15 {
		t.Error("the record of a policy that came back is lost")
	}
	// The other member of a cluster used it later.
	day()
	o := OpenUsage(filepath.Join(t.TempDir(), "usage.json"))
	o.now = u.now
	o.Entered(c)
	o.Sample("nft", map[string]int64{"old": 1})
	o.Save()
	u.Save()
	u.Import(o.Export())
	o.Import(u.Export())
	if u.Digest() != o.Digest() || !u.Of()["old"].Last.Equal(at) {
		t.Error("the members do not agree", u.Export(), o.Export())
	}
}
