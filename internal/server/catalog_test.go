package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/update"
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

// A container made by hand takes its address from the plan as well, and the
// passwords of what runs together with it stay secret.
func TestContainersMadeByHand(t *testing.T) {
	s, net, _, admin := ready(t)
	net.do("POST", "/container-apps/ntfy/install", admin, `{}`, 200)
	net.change(admin, 200, add("containers", map[string]any{"name": "wiki", "image": "docker.io/library/nginx:1.29", "interface": "apps", "address": "auto",
		"companions": []any{map[string]any{"name": "db", "image": "docker.io/library/postgres:17", "environment": []any{map[string]any{"name": "PASS", "value": "not for everyone"}}}}}))
	if a := net.do("GET", "/config/draft", admin, "", 200); strings.Contains(jsonOf(t, a), "not for everyone") {
		t.Error("the answer shows the password of a companion")
	}
	net.change(admin, 200, add("zones", map[string]any{"name": "other", "interfaces": []any{}}))
	c := s.engine.RawDraft()
	x := model.Containers(c)[1]
	if e := model.List(model.Companions(x)[0].Environment); x.Address != "wiki" || e[0].Value != "not for everyone" {
		t.Errorf("address %s, settings %+v", x.Address, e)
	}
	if x := model.Containers(model.Effective(c))[1]; x.Address == model.Containers(model.Effective(c))[0].Address || !strings.HasPrefix(x.Address, "192.168.") {
		t.Errorf("address %s", x.Address)
	}
	// The name of a companion arrives whole.
	s.Updates = &update.Manager{}
	file := "kind: Secret\\nmetadata: { name: s }\\nstringData: { k: not for everyone }\\n---\\nkind: Pod\\nmetadata: { name: shop }\\nspec: { containers: [{ name: shop, image: y, envFrom: [{ secretRef: { name: s } }] }] }"
	if a := net.do("POST", "/kubernetes-files", admin, `{"text":"`+file+`"}`, 200); strings.Contains(jsonOf(t, a), "not for everyone") || !strings.Contains(jsonOf(t, a), `"containers":["shop"]`) {
		t.Errorf("%v", a)
	}
	net.do("POST", "/kubernetes-files", admin, `{"text":"kind: CronJob"}`, 422)
	net.do("POST", "/kubernetes-files", admin, `{"text":"`+strings.Repeat("a", 1000001)+`"}`, 413)

	if a := net.do("POST", "/containers/wiki%2Fdb/update", admin, "", 409); !strings.Contains(jsonOf(t, a), "container wiki/db") {
		t.Errorf("%v", a)
	}
}

// The pages store the whole draft. What belongs to a container follows it there too.
func TestContainersTakeTheirPoliciesAlong(t *testing.T) {
	s, net, _, admin := ready(t)
	empty := s.engine.RawDraft()
	net.do("POST", "/container-apps/ntfy/install", admin, `{"from":["inside"]}`, 200)
	set := func(change func(map[string]any)) {
		t.Helper()
		net.change(admin, 200, func(c map[string]any) {
			for _, x := range c["containers"].([]any) {
				change(x.(map[string]any))
			}
		})
	}
	set(func(x map[string]any) { x["address"] = "192.168.50.99" })
	c := s.engine.RawDraft()
	if x := model.Containers(c)[0]; x.Address != "ntfy" || model.Containers(model.Effective(c))[0].Address != "192.168.50.99" {
		t.Errorf("address %s, %s", x.Address, model.Containers(model.Effective(c))[0].Address)
	}
	a := jsonOf(t, net.do("GET", "/containers/ntfy/removal", admin, "", 200))
	if !strings.Contains(a, "inside-to-ntfy") || strings.Contains(a, `"containers"`) {
		t.Errorf("it goes with %s", a)
	}
	net.do("GET", "/containers/nothing/removal", admin, "", 404)
	net.change(admin, 200, func(c map[string]any) { delete(c, "containers") })
	if d := model.Diff(empty, s.engine.RawDraft()); len(d) > 0 {
		t.Errorf("left: %+v", d)
	}
}

// Files of other people become settings like all others, and their secrets stay secret.
func TestComposeAndHelm(t *testing.T) {
	s, net, _, admin := ready(t)
	body := func(v map[string]any) string { return jsonOf(t, v) }
	a := net.do("POST", "/kubernetes-files", admin, body(map[string]any{
		"name": "shop", "values": "PASS=not for everyone", "firewallAddress": true, "from": []string{},
		"text":  "services:\n  web:\n    image: nginx:1.29\n    environment: { P: $PASS }\n    volumes: ['./nginx.conf:/etc/nginx/nginx.conf:ro']\n",
		"files": []any{map[string]any{"name": "./nginx.conf", "text": "also secret"}},
	}), 200)
	if j := jsonOf(t, a); strings.Contains(j, "not for everyone") || strings.Contains(j, "also secret") || !strings.Contains(j, `"name":"shop"`) {
		t.Errorf("%s", j)
	}
	x := model.Containers(s.engine.RawDraft())
	if len(x) != 1 || model.List(x[0].Environment)[0].Value != "not for everyone" || model.List(x[0].Files)[0].Text != "also secret" {
		t.Fatalf("%+v", x)
	}
	// Saving what was read keeps what is masked.
	got := net.do("GET", "/config/draft", admin, "", 200)
	if strings.Contains(jsonOf(t, got), "also secret") {
		t.Error("the draft shows the file")
	}
	net.do("DELETE", "/installed-apps/shop", admin, "", 200)
	if x := model.Containers(s.engine.RawDraft()); len(x) != 0 {
		t.Errorf("%d are left", len(x))
	}

	// The program for charts is not there, and then one that answers.
	net.do("POST", "/kubernetes-files", admin, `{"chart":"oci://example.com/web"}`, 422)
	s.Helm = filepath.Join(t.TempDir(), "helm")
	for d := filepath.Dir(s.Helm); d != os.TempDir() && d != "/"; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // the program runs as nobody
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.Helm, []byte("#!/bin/sh\nprintf %s '"+`{"Name":"web","Chart":"web","Version":"1.2.3","Text":"kind: Pod\nmetadata: { name: web }\nspec: { containers: [{ name: web, image: nginx:1.29 }] }"}`+"'\n"), 0o755); err != nil { //nolint:gosec // a program
		t.Fatal(err)
	}
	if a := net.do("POST", "/kubernetes-files", admin, `{"chart":"oci://example.com/web"}`, 200); !strings.Contains(jsonOf(t, a), `"name":"web"`) {
		t.Errorf("%s", jsonOf(t, a))
	}
	net.do("POST", "/kubernetes-files", admin, `{}`, 422)
}
