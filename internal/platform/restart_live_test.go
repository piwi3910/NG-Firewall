package platform

import (
	"os"
	"testing"
	"time"
)

// With a real Kubernetes, started by test/watchdog/container.sh.
func TestRestartLive(t *testing.T) {
	file := os.Getenv("KVGUARD_KUBECONFIG")
	if file == "" {
		t.Skip("runs in test/watchdog/container.sh")
	}
	c, err := newClient(file)
	if err != nil {
		t.Fatal(err)
	}
	pods := func(app string) (names []string) {
		l, err := c.pods(t.Context(), "default")
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range l {
			if p.Metadata.Labels[appLabel] == app && p.Metadata.Deleting == nil && p.Status.Phase == "Running" {
				names = append(names, p.Metadata.Name)
			}
		}
		return names
	}
	old, other := pods("web"), pods("other")
	if len(old) != 1 || len(other) != 1 {
		t.Fatalf("the pods are %q and %q", old, other)
	}
	if err := c.end(t.Context(), "default", func(app string) bool { return app == "web" }); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		if now := pods("web"); len(now) == 1 && now[0] != old[0] {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no new pod started")
		}
	}
	if now := pods("other"); len(now) != 1 || now[0] != other[0] {
		t.Errorf("the other pod is %q now, not %q", now, other)
	}
	if err := c.end(t.Context(), "default", func(string) bool { return false }); err == nil {
		t.Error("nothing to restart is no error")
	}
}
