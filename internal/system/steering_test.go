package system

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestCPUMask(t *testing.T) {
	for n, want := range map[int]string{1: "1", 4: "f", 32: "ffffffff", 33: "1,ffffffff", 72: "ff,ffffffff,ffffffff"} {
		if got := cpuMask(n); got != want {
			t.Errorf("cpuMask(%d) = %s, want %s", n, got, want)
		}
	}
}

func TestSteer(t *testing.T) {
	sys := t.TempDir()
	port := func(name string, queues ...string) {
		for _, q := range queues {
			d := filepath.Join(sys, name, "queues", q)
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "rps_cpus"), []byte("0"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	port("one", "rx-0")
	port("many", "rx-0", "rx-1")
	port("dsl", "rx-0", "rx-1")
	r := render.Rendered{Physical: []string{"one", "many", "dsl", "gone"}, PPPoEPorts: map[string]bool{"dsl": true}}
	if err := steer(r, sys, 2); err != nil {
		t.Fatal(err)
	}
	port("four", "rx-0", "rx-1", "rx-2", "rx-3")
	if err := steer(render.Rendered{Physical: []string{"four"}}, sys, 32); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(sys, "four", "queues", "rx-0", "rps_cpus")); string(b) != "0" {
		t.Errorf("a card with four queues also got %s", b)
	}
	for name, want := range map[string]string{"one": "3", "many": "0", "dsl": "3"} {
		b, _ := os.ReadFile(filepath.Join(sys, name, "queues", "rx-0", "rps_cpus"))
		if string(b) != want {
			t.Errorf("%s: %s, want %s", name, b, want)
		}
	}
}
