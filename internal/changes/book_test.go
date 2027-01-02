package changes

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestBook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	b := Open(path)
	key := "agent"
	for range 50 {
		if _, err := b.Add(api.ChangeRequest{Title: "x", User: "ann", Token: &key}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Add(api.ChangeRequest{Title: "x", User: "ann", Token: &key}); !errors.Is(err, ErrMany) {
		t.Error("one key can fill the list:", err)
	}
	if _, err := b.Add(api.ChangeRequest{Title: "mine", User: "ann"}); err != nil {
		t.Error("a key keeps others out:", err)
	}
	failed := errors.New("no")
	if _, err := b.Decide(1, func(*api.ChangeRequest) error { return failed }); !errors.Is(err, failed) {
		t.Error(err)
	}
	// What failed stays open, and what was decided stays so after a restart.
	if _, err := b.Decide(1, func(r *api.ChangeRequest) error { r.State = api.ChangeRequestStateApplied; return nil }); err != nil {
		t.Error(err)
	}
	b = Open(path)
	if r, err := b.Get(1); err != nil || r.State != api.ChangeRequestStateApplied {
		t.Error(r, err)
	}
	if _, err := b.Decide(1, func(*api.ChangeRequest) error { return nil }); !errors.Is(err, ErrDecided) {
		t.Error(err)
	}
	if r, err := b.Add(api.ChangeRequest{Title: "next", User: "bob"}); err != nil || r.Id != 52 {
		t.Error(r.Id, err)
	}
}
