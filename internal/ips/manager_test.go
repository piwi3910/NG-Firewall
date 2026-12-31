package ips

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrimRemovesTheOldest(t *testing.T) {
	dir := t.TempDir()
	for i, n := range []string{"new", "old", "middle"} {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, make([]byte, 100), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-time.Duration([]int{0, 2, 1}[i]) * time.Hour)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	left := func() (out string) {
		l, _ := os.ReadDir(dir)
		for _, e := range l {
			out += e.Name() + " "
		}
		return out
	}
	trim(dir, 300)
	if got := left(); got != "middle new old " {
		t.Error("removed something without need:", got)
	}
	trim(dir, 200)
	if got := left(); got != "middle new " {
		t.Error("left", got)
	}
	trim(filepath.Join(dir, "none"), 0)
}
