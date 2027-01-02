package websites

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestFilter(t *testing.T) {
	in := func(c, h string) bool { return c == "games" && h == "play.example" }
	open := Filter{Categories: []string{"games"}, Block: []string{"bad.org", "*.worse.org"}, Allow: []string{"good.bad.org"}}
	school := Filter{OnlyAllowed: true, Allow: []string{"school.example"}}
	strict := Filter{StopUnnamed: true}
	for _, x := range []struct {
		f       Filter
		host    string
		web     bool
		blocked bool
	}{
		{open, "example.com", true, false},
		{open, "BAD.org.", true, true},
		{open, "www.bad.org", true, true},
		{open, "notbad.org", true, false},
		{open, "a.worse.org", true, true},
		{open, "x.good.bad.org", true, false},
		{open, "play.example", true, true},
		{open, "", false, false},
		{open, "192.0.2.1", true, false},
		{school, "www.school.example", true, false},
		{school, "example.com", true, true},
		{school, "", true, true},
		{school, "", false, false},
		{school, "192.0.2.1", true, true},
		{strict, "", false, true},
		{strict, "example.com", true, false},
		{Filter{Block: []string{"192.0.2.1"}}, "192.0.2.1", true, true},
	} {
		if blocked, why := x.f.Judge(x.host, x.web, in); blocked != x.blocked {
			t.Errorf("%+v %q: %v, %s", x.f, x.host, blocked, why)
		}
	}
}

func TestDownload(t *testing.T) {
	dir, asked, body := t.TempDir(), 0, "# a comment\ncasino.example\nbet.example\n"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.URL.Path != "/gambling" {
			http.NotFound(w, r)
			return
		}
		tag := fmt.Sprintf(`"%d"`, len(body))
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", tag)
		fmt.Fprint(w, body)
	}))
	defer s.Close()
	c := model.Config{WebFilters: &[]api.WebFilter{{Name: "kids", Categories: &[]api.WebCategoryName{"gambling", "games"}}}}
	m := New(dir, s.URL+"/%s")
	m.Running(c)
	ctx, now := context.Background(), time.Now()
	for _, k := range m.used() {
		if !m.due(k, now) {
			t.Error(k, "is not due")
		}
		m.update(ctx, k)
	}
	j := NewJudges(dir)
	j.Use(Filters(c))
	for host, want := range map[string]bool{"casino.example": true, "www.bet.example": true, "example": false, "xbet.example": false} {
		if got, _ := j.Named("kids", host, true); got != want {
			t.Errorf("%s: %v", host, got)
		}
		if got := m.Check(host).Filters[0].Blocked; got != want {
			t.Errorf("check of %s: %v", host, got)
		}
	}
	if why := m.Why("kids", "casino.example"); why != "Gambling" {
		t.Error("reason:", why)
	}
	for _, x := range m.Status() {
		if x.Name == "gambling" && (x.Domains == nil || *x.Domains != 2 || x.Error != nil) || x.Name == "games" && (x.Error == nil || x.Updated != nil) {
			t.Errorf("status: %+v", x)
		}
	}
	// Not again too soon, also after a restart and after an error.
	m = New(dir, s.URL+"/%s")
	m.Running(c)
	for k, after := range map[string]time.Duration{"gambling": every, "games": again} {
		if m.due(k, now.Add(after-time.Minute)) {
			t.Errorf("%s is due too early", k)
		}
		if !m.due(k, now.Add(after+time.Minute)) {
			t.Errorf("%s is not due", k)
		}
	}
	path := filepath.Join(dir, "gambling")
	before, _ := os.Stat(path)
	m.update(ctx, "gambling")
	if after, _ := os.Stat(path); !after.ModTime().Equal(before.ModTime()) || before.Mode().Perm() != 0o644 {
		t.Error("wrote the same list again, or others cannot read it")
	}
	body = "poker.example\n"
	m.update(ctx, "gambling")
	j.now.Store(&judging{j.now.Load().filters, j.load(j.now.Load().filters)})
	if got, _ := j.Named("kids", "poker.example", true); !got {
		t.Error("does not notice a new list")
	}
	body = "<html>\n<body>\nplease sign in\n"
	m.update(ctx, "gambling")
	if got := m.Check("poker.example"); !got.Filters[0].Blocked {
		t.Error("a page of a hotel replaced the list")
	}
	// The next start of a part of the disk that has no lists.
	_ = os.Remove(path)
	if !m.due("gambling", now.Add(again+time.Minute)) {
		t.Error("does not notice that the list is gone")
	}
}

// TestRealLists downloads from the maker, so it only runs when asked.
func TestRealLists(t *testing.T) {
	if os.Getenv("REAL_LISTS") == "" {
		t.Skip("set REAL_LISTS to download a list")
	}
	m := New(t.TempDir(), Source)
	m.Running(model.Config{WebFilters: &[]api.WebFilter{{Name: "x", Categories: &[]api.WebCategoryName{"social"}}}})
	m.update(context.Background(), "social")
	if x := m.Check("www.facebook.com"); len(x.Categories) != 1 {
		t.Errorf("%+v %+v", x, m.Status())
	}
	p := *m.state["social"]
	t.Log(p.Names, p.Tag, p.Modified)
	before := p.Names
	if answered, err := m.fetch(context.Background(), "social", &p); !answered || err != nil || p.Names != before {
		t.Error("asking again:", err)
	}
}
