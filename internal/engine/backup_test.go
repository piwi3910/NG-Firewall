package engine

import (
	"bytes"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func withPPPoE(c *model.Config) {
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "dsl", Type: api.InterfaceTypePppoe, Parent: &c.Interfaces[0].Name, Username: model.Ptr("me"), Password: model.Ptr("very secret")})
}

func edit(t *testing.T, e *Engine, change func(*model.Config)) api.Draft {
	t.Helper()
	c := model.Clone(e.draft.Config)
	change(&c)
	d, err := e.SetDraft(e.draft.Revision, c)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBackup(t *testing.T) {
	old := open(t, t.TempDir(), &fakeSystem{})
	edit(t, old, withPPPoE)
	if _, err := old.Commit(t.Context(), "me", old.Draft().Revision, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Backup("short"); err == nil {
		t.Error("took a short password")
	}
	own, err := old.Backup("")
	if err != nil {
		t.Fatal(err)
	}
	moved, err := old.Backup("a long password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(own+moved, "very secret") {
		t.Error("a secret can be read in the file")
	}

	if _, err := old.HiddenBackup(""); err == nil {
		t.Error("everything is encrypted without a password")
	}
	hidden, err := old.HiddenBackup("a long password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hidden, "pppoe") {
		t.Errorf("not everything is encrypted:\n%s", hidden)
	}
	third := open(t, t.TempDir(), &fakeSystem{})
	if _, err := third.LoadFile(hidden, "another password"); err != ErrWrongPassword {
		t.Error(err)
	}
	if _, err := third.LoadFile(hidden, ""); err != ErrNoPassword {
		t.Error(err)
	}
	if d, err := third.LoadFile(hidden, "a long password"); err != nil || len(d.Config.Interfaces) != len(old.Draft().Config.Interfaces) {
		t.Error(err)
	}

	other := open(t, t.TempDir(), &fakeSystem{})
	var refused Refused
	if _, err := other.LoadFile(own, ""); !errors.As(err, &refused) || !strings.Contains(err.Error(), "with a password") {
		t.Error(err)
	}
	if _, err := other.LoadFile(moved, ""); err != ErrNoPassword {
		t.Error(err)
	}
	if _, err := other.LoadFile(moved, "another password"); err != ErrWrongPassword {
		t.Error(err)
	}
	if _, err := other.LoadFile("what is this", ""); !errors.As(err, &refused) {
		t.Error(err)
	}
	for _, text := range []string{moved, "\ufeff" + strings.ReplaceAll(moved, "\n", "\r\n")} {
		if _, err := other.LoadFile(text, "a long password"); err != nil {
			t.Fatal(err)
		}
		if d := model.Diff(old.running.Config, other.draft.Config); len(d) != 0 {
			t.Errorf("the draft differs: %v", d)
		}
	}
	if _, err := old.LoadFile(own, ""); err != nil || len(old.Draft().Changes) != 0 {
		t.Error(err, old.Draft().Changes)
	}
}

// The provider assigns the address, so nobody has to say that there is none.
func TestDialUpMode(t *testing.T) {
	e := open(t, t.TempDir(), &fakeSystem{})
	d := edit(t, e, withPPPoE)
	if p := d.Problems; len(p) != 0 {
		t.Error(p)
	}
}

// pictures is a store of images in memory.
type pictures map[string][]byte

func (p pictures) ImagesOf(names []string, _ int) map[string][]byte {
	out := map[string][]byte{}
	for _, n := range names {
		if p[n] != nil {
			out[n] = p[n]
		}
	}
	return out
}

func (p pictures) ImportImages(in map[string][]byte) error { maps.Copy(p, in); return nil }

func TestBackupHasImages(t *testing.T) {
	const logo, back, gone = "logo-0123456789ab.png", "back-0123456789ab.jpg", "gone-0123456789ab.png"
	store, there := pictures{logo: bytes.Repeat([]byte{0, 1, 250}, 999), back: {7}, "unused-0123456789ab.png": {1}}, pictures{}
	old, other := open(t, t.TempDir(), &fakeSystem{}), open(t, t.TempDir(), &fakeSystem{})
	old.Images, other.Images = store, there
	edit(t, old, func(c *model.Config) {
		c.GuestAccess = &api.GuestAccess{Page: &api.GuestPage{BackgroundImage: model.Ptr(back), Blocks: &[]api.GuestBlock{
			{Name: "logo", Type: api.GuestBlockTypeImage, Image: model.Ptr(logo)}, {Name: "gone", Type: api.GuestBlockTypeImage, Image: model.Ptr(gone)}}}}
	})
	if _, err := old.Commit(t.Context(), "me", old.Draft().Revision, "", 0); err != nil {
		t.Fatal(err)
	}
	plain, err := old.Backup("a long password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "unused") || !strings.Contains(plain, "Without the image "+gone) {
		t.Error("the file does not say what is in it")
	}
	hidden, err := old.HiddenBackup("a long password")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{plain, strings.ReplaceAll(plain, "\n", "\r\n"), hidden} {
		clear(there)
		if _, err := other.LoadFile(text, "a long password"); err != nil {
			t.Fatal(err)
		}
		if len(there) != 2 || !bytes.Equal(there[logo], store[logo]) || !bytes.Equal(there[back], store[back]) {
			t.Errorf("the images did not come back: %d", len(there))
		}
	}
}
