package server

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestRenameThroughTheDraft(t *testing.T) {
	s, net, _, admin := ready(t)
	net.change(admin, 200, add("users", map[string]any{"name": "eye", "role": "viewer", "password": pw}))
	net.commit(admin, 200)
	eye := net.signIn("eye", pw, "", 200)
	net.change(admin, 200, add("groups", map[string]any{"name": "watchers", "members": []string{"eye"}}))
	net.do("GET", "/config/draft/references?collection=users&name=eye", eye, "", 200)
	net.do("GET", "/config/draft/references?collection=nothing&name=eye", eye, "", 422)
	before, _ := model.User(s.engine.RawDraft(), "eye")
	body := func(from, to string) string {
		return `{"revision":` + jsonOf(t, s.engine.Draft().Revision) + `,"collection":"users","from":"` + from + `","to":"` + to + `"}`
	}
	net.do("POST", "/config/draft/rename", eye, body("eye", "ear"), 403)
	net.do("POST", "/config/draft/rename", admin, `{"revision":0,"collection":"users","from":"eye","to":"ear"}`, 409)
	net.do("POST", "/config/draft/rename", admin, body("nobody", "ear"), 422)
	a := net.do("POST", "/config/draft/rename", admin, body("eye", "ear"), 200)
	after, ok := model.User(s.engine.RawDraft(), "ear")
	if !ok || model.Str(after.Password) != model.Str(before.Password) || model.Str(before.Password) == "" {
		t.Error("the user lost the password")
	}
	if strings.Contains(jsonOf(t, a), model.Str(before.Password)) {
		t.Error("the answer shows the password")
	}
	if g := s.engine.RawDraft().Groups; len(g) == 0 || strings.Join(model.List(g[len(g)-1].Members), " ") != "ear" {
		t.Errorf("groups %v", g)
	}
	// A client that sends the whole draft with another name for the same entry does the same.
	net.change(admin, 200, func(c map[string]any) {
		for _, u := range c["users"].([]any) {
			if u := u.(map[string]any); u["name"] == "ear" {
				u["name"] = "nose"
			}
		}
	})
	if u, ok := model.User(s.engine.RawDraft(), "nose"); !ok || model.Str(u.Password) != model.Str(before.Password) {
		t.Error("the user lost the password")
	}
	if g := s.engine.RawDraft().Groups; strings.Join(model.List(g[len(g)-1].Members), " ") != "nose" {
		t.Errorf("groups %v", g)
	}
	replace := func() string {
		return `{"revision":` + jsonOf(t, s.engine.Draft().Revision) + `,"collection":"users","name":"nose","with":"admin"}`
	}
	net.do("POST", "/config/draft/replace", eye, replace(), 403)
	net.do("POST", "/config/draft/replace", admin, replace(), 200)
	if g := s.engine.RawDraft().Groups; strings.Join(model.List(g[len(g)-1].Members), " ") != "admin" {
		t.Errorf("groups %v", g)
	}
}
