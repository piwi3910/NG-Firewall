package server

import (
	"strings"
	"testing"
)

func TestAddressPlan(t *testing.T) {
	_, remote, c := newServer(t)
	const admin = ""
	remote.do("GET", "/status/address-plan", "", "", 401)
	c.do("POST", "/tools/free-address", admin, `{"subnet":"home"}`, 404)
	c.change(admin, 200, func(x map[string]any) {
		x["subnets"] = []any{map[string]any{"name": "home", "prefix": "10.77.0.0/16"}}
		x["allocations"] = []any{map[string]any{"name": "nas", "subnet": "home", "address": "10.77.0.2"}}
	})
	// The draft counts, so that nobody gets the same address twice before a commit.
	free := func(body string, want int) string {
		s, _ := c.do("POST", "/tools/free-address", admin, body, want)["address"].(string)
		return s
	}
	if a := free(`{"subnet":"home"}`, 200); a != "10.77.0.3" {
		t.Error(a)
	}
	if a := free(`{"subnet":"home","prefixLength":24}`, 200); a != "10.77.1.0/24" {
		t.Error(a)
	}
	free(`{"subnet":"home","prefixLength":8}`, 409)
	free(`{"subnet":"home","prefixLength":24,"count":2}`, 422)
	s := c.do("GET", "/status/address-plan", admin, "", 200)["subnets"].([]any)[0].(map[string]any)
	if s["nextFree"] != "10.77.0.3" || !strings.Contains(s["prefix"].(string), "10.77") {
		t.Errorf("%v", s)
	}
}
