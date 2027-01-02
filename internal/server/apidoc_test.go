package server

import (
	"encoding/json"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"

	apispec "github.com/azrtydxb/Kuvryn-Guard/api"
)

type described struct {
	Tags  []struct{ Name, Description string }
	Paths map[string]map[string]struct {
		OperationID string `json:"operationId"`
		Summary     string
		Tags        []string
		Security    *[]any
		Parameters  []struct {
			Ref               string `json:"$ref"`
			Name, Description string
		}
		Roles       []string `json:"x-roles"`
		SessionOnly bool     `json:"x-session-only"`
	}
}

func describedAPI(t *testing.T) (d described) {
	t.Helper()
	b, err := description()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// The page with the API documentation has nothing but this to show.
func TestTheAPIIsDocumented(t *testing.T) {
	d := describedAPI(t)
	tags := map[string]bool{}
	for _, x := range d.Tags {
		tags[x.Name] = x.Description != ""
	}
	for path, methods := range d.Paths {
		for method, op := range methods {
			if op.Summary == "" {
				t.Errorf("%s %s has no summary", method, path)
			}
			if len(op.Tags) != 1 || !tags[op.Tags[0]] {
				t.Errorf("%s %s needs one of the tags at the top of api/openapi.yaml, and has %q", method, path, op.Tags)
			}
			for _, p := range op.Parameters {
				if p.Ref == "" && p.Description == "" {
					t.Errorf("%s %s: the parameter %s has no description", method, path, p.Name)
				}
			}
		}
	}
}

// Nothing of the file gets lost on its way to JSON.
func TestTheDescriptionIsWhole(t *testing.T) {
	b, err := description()
	if err != nil {
		t.Fatal(err)
	}
	var got, file, want any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(apispec.YAML, &file); err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	for _, methods := range got.(map[string]any)["paths"].(map[string]any) {
		for _, op := range methods.(map[string]any) {
			delete(op.(map[string]any), "x-roles")
			delete(op.(map[string]any), "x-session-only")
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Error("the JSON differs from api/openapi.yaml")
	}
}

func TestTheDescriptionSaysWhoMay(t *testing.T) {
	d := describedAPI(t)
	for _, x := range []struct {
		method, path string
		roles        []string
		session      bool
	}{
		{"get", "/status", []string{"admin", "operator", "viewer"}, false},
		{"post", "/config/commit", []string{"admin", "operator"}, false},
		{"get", "/audit", []string{"admin"}, false},
		{"post", "/password", nil, true},
		{"post", "/users/{name}/password", []string{"admin"}, true},
		{"post", "/session", nil, false},
	} {
		op := d.Paths[x.path][x.method]
		if !reflect.DeepEqual(op.Roles, x.roles) || op.SessionOnly != x.session {
			t.Errorf("%s %s: %v, %v", x.method, x.path, op.Roles, op.SessionOnly)
		}
	}
	_, net, local := newServer(t)
	net.do("GET", "/openapi.json", "", "", 401)
	if local.do("GET", "/openapi.json", "", "", 200)["openapi"] != "3.1.0" {
		t.Error("the answer is not the description")
	}
}
