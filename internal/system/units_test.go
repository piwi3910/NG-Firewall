package system

import (
	"reflect"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestStops(t *testing.T) {
	old := []render.Unit{{Name: "a.service"}, {Name: "b.service", Optional: true}, {Name: "c.service"}}
	got := stops(parseUnits(listUnits(old)), []render.Unit{{Name: "c.service"}})
	if want := [][]string{{"stop", "a.service"}, {"--no-block", "stop", "b.service"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}
