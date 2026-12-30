package objects

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func TestLearnLeavesOutWhatWasJustRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := New(filepath.Join(t.TempDir(), "objects.json"), func() {})
		m.Define([]api.Address{{Name: "scanners", Type: api.AddressTypeDynamic}})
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
