package server

import (
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/model"
)

func TestAppsGoThroughTheDraft(t *testing.T) {
	s, net, _, admin := ready(t)
	net.change(admin, 200, add("users", map[string]any{"name": "eye", "role": "viewer", "password": pw}))
	net.commit(admin, 200)
	eye := net.signIn("eye", pw, "", 200)
	net.do("GET", "/container-apps", eye, "", 200)
	net.do("POST", "/container-apps/ntfy/install", eye, `{}`, 403)
	net.do("POST", "/container-apps/nothing/install", admin, `{}`, 404)
	net.do("POST", "/container-apps/unifi/install", admin, `{}`, 422)
	net.do("POST", "/container-apps/grafana/install", admin, `{}`, 422)

	a := net.do("POST", "/container-apps/grafana/install", admin, `{"from":["inside"],"settings":[{"name":"PASSWORD","value":"not for everyone"}]}`, 200)
	if strings.Contains(jsonOf(t, a), "not for everyone") {
		t.Error("the answer shows a password")
	}
	if c, _ := s.engine.Running(); len(model.Containers(c)) != 0 {
		t.Error("the app did not wait for a commit")
	}
	// Another change of the draft must not lose the password.
	net.do("POST", "/container-apps/ntfy/install", admin, `{}`, 200)
	kept := false
	for _, x := range model.Containers(s.engine.RawDraft()) {
		for _, e := range model.List(x.Environment) {
			kept = kept || e.Value == "not for everyone"
		}
	}
	if !kept {
		t.Error("the password got lost")
	}
	net.commit(admin, 200)
	net.do("DELETE", "/status/container-data/grafana", admin, "", 409)
	net.do("DELETE", "/installed-apps/grafana", eye, "", 403)
	net.do("DELETE", "/installed-apps/grafana", admin, "", 200)
	net.do("DELETE", "/installed-apps/grafana", admin, "", 404)
	// The running one still uses its data.
	net.do("DELETE", "/status/container-data/grafana", admin, "", 409)
}
