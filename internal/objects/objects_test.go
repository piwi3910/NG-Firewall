package objects

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestLearnLeavesOutWhatWasJustRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := New(filepath.Join(t.TempDir(), "objects.json"), func() {})
		m.Define(model.Config{Addresses: []api.Address{{Name: "scanners", Type: api.AddressTypeDynamic}}})
		count := func() int { return m.Status("scanners")[0].Count }
		learn := func() {
			t.Helper()
			if err := m.Learn("scanners", []string{"192.0.2.1"}, time.Hour); err != nil {
				t.Fatal(err)
			}
		}
		learn()
		if count() != 1 {
			t.Fatal("not learned")
		}
		if err := m.Replace("scanners", nil, 0); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		if learn(); count() != 0 {
			t.Error("came back at once")
		}
		time.Sleep(forget)
		if learn(); count() != 1 {
			t.Error("a new visit was not remembered")
		}
	})
}

func TestCommitsDoNotDownloadReadyMadeListsAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "objects.json")
	drop := api.AddressCatalogSpamhausDrop
	defs := []api.Address{{Name: "drop", Type: api.AddressTypeFeed, Catalog: &drop, RefreshMinutes: model.Ptr(1)}, {Name: "own", Type: api.AddressTypeFeed, Url: model.Ptr("https://a.example")}}
	m := New(path, func() {})
	m.Define(model.Config{Addresses: defs})
	if !m.objects["drop"].next.IsZero() {
		t.Error("the first download has to wait")
	}
	m.objects["drop"].updated = time.Now()
	m.objects["own"].updated = time.Now()
	m.save()
	for _, m := range []*Manager{m, New(path, func() {})} { // the second is after a restart
		m.Define(model.Config{Addresses: defs})
		if d := time.Until(m.objects["drop"].next); d < 23*time.Hour {
			t.Errorf("Spamhaus allows one download a day, the next is in %s", d)
		}
		if !m.objects["own"].next.IsZero() {
			t.Error("a commit used to download other lists again")
		}
	}
}
