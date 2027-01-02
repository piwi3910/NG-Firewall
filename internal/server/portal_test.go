package server

import "testing"

func TestPortalUsersStayOutOfTheWebInterface(t *testing.T) {
	_, net, _, admin := ready(t)
	net.change(admin, 200, add("users", map[string]any{"name": "ann"}, map[string]any{"name": "vera", "role": "viewer"}))
	net.commit(admin, 200)
	for _, n := range []string{"ann", "vera"} {
		net.do("POST", "/users/"+n+"/password", admin, `{"password":"`+pw+`"}`, 204)
	}
	before := net.signIn("ann", pw, "", 200)
	net.do("GET", "/session", before, "", 200)

	net.change(admin, 200, func(c map[string]any) {
		c["acme"] = map[string]any{"acceptTerms": true}
		zone := c["zones"].([]any)[0].(map[string]any)["name"]
		c["certificates"] = []any{map[string]any{"name": "vpn", "domains": []any{"vpn.example.com"}, "challenge": "http", "zone": zone}}
		c["portal"] = map[string]any{"enabled": true, "hostName": "vpn.example.com", "certificate": "vpn", "from": []any{zone}}
	})
	net.commit(admin, 200)
	net.do("GET", "/session", before, "", 401)
	net.do("GET", "/users", before, "", 401)
	if r := net.do("POST", "/session", "", `{"username":"ann","password":"`+pw+`"}`, 403); r["message"] == nil {
		t.Errorf("answer %v", r)
	}
	net.do("GET", "/status", net.signIn("vera", pw, "", 200), "", 200)
	net.do("GET", "/status", admin, "", 200)
}
