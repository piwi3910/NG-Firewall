package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepare(t *testing.T) {
	d := t.TempDir()
	template, dir := filepath.Join(d, "template"), filepath.Join(d, "data")
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(dir, name)); return err == nil }
	again := func() {
		t.Helper()
		if err := prepare(template, dir); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(template, "PG_VERSION"), "17\n")
	write(filepath.Join(template, "base", "1"), "x")
	write(filepath.Join(dir+".new", "half"), "left by a copy that was cut short")
	again()
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 || !exists("base/1") || exists("half") {
		t.Fatal("the copy is not right", st, err)
	}
	write(filepath.Join(dir, "own"), "x")
	again()
	if !exists("own") {
		t.Error("a good database was replaced")
	}
	write(filepath.Join(template, "PG_VERSION"), "18\n")
	again()
	if exists("own") {
		t.Error("the database of another version is still there")
	}
}
