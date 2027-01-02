package model

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestTogether(t *testing.T) {
	for _, x := range []struct {
		name, description, app, want string
	}{
		{"web", "From a Docker Compose file, pod shop/web", "", "From a Docker Compose file shop"},
		{"web", "My own web server", "", ""},
		{"web", "From a friend", "", ""},
		{"unifi", "", "unifi", "unifi unifi"},
		{"unifi-db", "", "unifi/db", "unifi unifi"},
		{"second-db", "", "unifi/db", "unifi second"},
	} {
		if got := Together(api.Container{Name: x.name, Description: &x.description, App: &x.app}); got != x.want {
			t.Errorf("%s: %q, want %q", x.name, got, x.want)
		}
	}
}
