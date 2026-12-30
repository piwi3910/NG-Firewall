package server

import "testing"

func TestMeasuresAreUnique(t *testing.T) {
	m := &measures{at: map[string]int{}}
	m.gauge("up", "", 1, "name", "a")
	m.gauge("up", "", 0, "name", "a")
	m.gauge("up", "", 0, "name", "b")
	if len(m.list) != 1 || len(m.list[0].Samples) != 2 || m.list[0].Samples[0].Value != 1 {
		t.Errorf("%+v", m.list)
	}
}
