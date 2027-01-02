package helm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubeVersion(t *testing.T) {
	b, err := os.ReadFile("../../packaging/modules/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "rancher/k3s:"+KubeVersion+"-") {
		t.Errorf("the platform has another version than %s", KubeVersion)
	}
}

func TestRender(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(filepath.Dir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	program := func(script string) string {
		p := filepath.Join(dir, "helm")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	r, err := Render(context.Background(), program(`grep -q '"Name":"a"' && test -w "$HOME" && echo '{"Text":"kind: Pod","Chart":"c","Version":"1","Name":"a"}'`), Request{Name: "a"})
	if err != nil || r.Text != "kind: Pod" {
		t.Errorf("%+v %v", r, err)
	}
	for script, want := range map[string]string{
		`echo '{"Error":"no such chart"}'`:       "no such chart",
		`echo broken >&2; exit 3`:                "broken",
		`head -c 20000000 /dev/zero | tr '\0' a`: "too large",
	} {
		if _, err := Render(context.Background(), program(script), Request{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", script, err)
		}
	}
	if _, err := Render(context.Background(), filepath.Join(dir, "none"), Request{}); err == nil {
		t.Error("no program, and no error")
	}
}
