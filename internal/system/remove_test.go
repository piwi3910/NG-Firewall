package system

import (
	"errors"
	"slices"
	"testing"
)

func TestRemoveWithWhatIsOnTop(t *testing.T) {
	there := []string{"bond", "bond.5", "stuck"}
	present := func(ns []string) []string {
		return slices.DeleteFunc(slices.Clone(ns), func(n string) bool { return !slices.Contains(there, n) })
	}
	del := func(n string) error {
		switch {
		case n == "stuck" || !slices.Contains(there, n):
			return errors.New("cannot delete " + n)
		case n == "bond":
			there = []string{"stuck"}
		}
		return nil
	}
	if err := remove([]string{"bond", "bond.5", "gone"}, present, del); err != nil {
		t.Error(err)
	}
	if err := remove([]string{"stuck"}, present, del); err == nil {
		t.Error("hides that an interface stays")
	}
}
