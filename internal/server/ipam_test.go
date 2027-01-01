package server

import (
	"context"
	"net/netip"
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
	// Without a plan, the networks of interfaces are known as well.
	remote.do("GET", "/status/networks", "", "", 401)
	c.change(admin, 200, func(x map[string]any) {
		x["subnets"], x["allocations"] = []any{}, []any{}
		x["interfaces"] = append(x["interfaces"].([]any), map[string]any{"name": "lab", "type": "bridge", "mode": "static", "addresses": []any{"10.78.1.1/24"}, "members": []any{}})
	})
	r := c.do("GET", "/status/networks", admin, "", 200)
	all := r["networks"].([]any)
	lab := all[len(all)-1].(map[string]any)
	if lab["interface"] != "lab" || lab["free"] != "10.78.1.2" || lab["dhcp"].(map[string]any)["start"] != "10.78.1.100" || r["unused"] == nil {
		t.Errorf("%v", r)
	}
}

// A device that never talked to the firewall is only known when it is asked.
func TestAddressInUse(t *testing.T) {
	s, _, c := newServer(t)
	const admin = ""
	s.inUse.Ask = func(_ context.Context, iface string, asked []netip.Addr) (map[netip.Addr]string, error) {
		out := map[netip.Addr]string{}
		for _, a := range asked {
			if iface == "b0" && (a.String() == "10.77.0.2" || a.String() == "10.77.0.4" || a.String() == "10.77.2.9") {
				out[a] = "cc:7b:00:00:00:09"
			}
		}
		return out, nil
	}
	c.change(admin, 200, func(x map[string]any) {
		x["interfaces"].([]any)[1].(map[string]any)["addresses"] = []any{"10.77.0.1/16"}
		x["dhcp"] = []any{}
		x["subnets"] = []any{map[string]any{"name": "home", "prefix": "10.77.0.0/16"}}
	})
	for path, want := range map[string]string{"/status/networks": "10.77.0.2", "/status/networks?ask=true": "10.77.0.3"} {
		if n := c.do("GET", path, admin, "", 200)["networks"].([]any)[0].(map[string]any); n["free"] != want {
			t.Errorf("%s: %v", path, n)
		}
	}
	for body, want := range map[string]string{`{"subnet":"home"}`: "10.77.0.3", `{"subnet":"home","count":2}`: "10.77.0.5-10.77.0.6", `{"subnet":"home","count":600}`: "10.77.2.10-10.77.4.97"} {
		if a := c.do("POST", "/tools/free-address", admin, body, 200)["address"]; a != want {
			t.Errorf("%s: %v", body, a)
		}
	}
	for q, want := range map[string]any{"address=10.77.2.9": "cc:7b:00:00:00:09", "address=10.77.2.8": nil, "address=10.77.2.9&interface=a0": nil, "address=10.99.0.1": nil} {
		if x := c.do("GET", "/status/address-user?"+q, admin, "", 200); x["mac"] != want {
			t.Errorf("%s: %v", q, x)
		}
	}
	c.do("GET", "/status/address-user?address=fd00::1", admin, "", 422)
}
