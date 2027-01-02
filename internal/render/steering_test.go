package render_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const classes = `
tag voice number 7 dscp ef
tag bulk number 8
tagging phones from inside dscp ef tag voice
bandwidth video priority high
bandwidth backup priority low
bandwidth plain priority normal
sdwan steering calls tag voice line cable line fiber quality voice
sdwan steering films bandwidth video line fiber strict
sdwan steering copies tag bulk bandwidth backup line cable
policy netflix from inside to outside action continue destination partners bandwidth video
policy gateway from inside to second action continue source partners way-out gateway 198.18.0.1
policy plain from inside to outside action allow service dns bandwidth plain
policy from-outside from outside to inside action continue bandwidth video
policy copies to outside action continue service https bandwidth backup
`

func chainOf(t *testing.T, rules, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut(rules, "  chain "+name+" {\n")
	if !ok {
		t.Fatalf("no chain %s", name)
	}
	body, _, _ := strings.Cut(rest, "  }\n")
	return body
}

func TestSteeringRules(t *testing.T) {
	c := config(t, sites("dubai")+classes)
	for _, p := range model.Validate(c) {
		t.Errorf("problem at %s: %s", strings.Join(p.Path, " "), p.Message)
	}
	c = model.Effective(c)
	r := render.Render(c, objects.Contents{})
	fiber, cable := render.Way{Line: "fiber", Weight: 1}, render.Way{Line: "cable", Weight: 3}
	s := render.Steering{Routes: map[string]render.Choice{
		"sdwan/calls":           {Internet4: []render.Way{cable}, Sites: map[string][]render.Way{"hq": {{Line: "cable", Tunnel: "sdw1-2-1", Weight: 3}}}},
		"netflix/sdwan/films":   {Internet4: []render.Way{fiber}},
		"copies/sdwan/copies":   {Internet4: []render.Way{cable}},
		"sdwan/copies":          {Internet4: []render.Way{cable}},
		"from-outside/not-this": {},
	}}
	*r.Steering = s
	rules := r.Ruleset(nil)
	loads(t, rules, render.SteerScript(c, s))

	// At the place of their policies, and only towards their zone.
	routes := chainOf(t, rules, "route_new")
	at := func(s string) int {
		i := strings.Index(routes, s)
		if i < 0 {
			t.Errorf("%q is missing in\n%s", s, routes)
		}
		return i
	}
	if !(at("goto steer_netflix/sdwan/films") < at("ip saddr @a4_partners") && at("ip saddr @a4_partners") < at("goto steer_copies/sdwan/copies")) {
		t.Errorf("the order is wrong:\n%s", routes)
	}
	for _, l := range strings.Split(routes, "\n") {
		if strings.Contains(l, "steer_netflix") && !strings.Contains(l, "fib daddr . mark oifname") {
			t.Errorf("not only for the zone of the policy: %s", l)
		}
	}
	lacks(t, routes, "steer_from-outside", "goto steer_sdwan/")
	// A policy that decides ends the search for the policies below it, not for tags.
	has(t, routes, "goto route_by_tag")
	tags := chainOf(t, rules, "route_by_tag")
	has(t, tags, "iifname { ", " return", "ct mark and 0xfff { 7 } goto steer_sdwan/calls", "ct mark and 0xfff { 8 } goto steer_sdwan/copies")

	// A class never takes traffic away from networks that the firewall knows.
	lacks(t, chainOf(t, rules, "steer_netflix/sdwan/films"), "0x0 ")
	has(t, chainOf(t, rules, "steer_netflix/sdwan/films"), "ct mark set", "ipv6 fib daddr oifname")
	// What a policy decided about the priority goes along into the tunnels.
	has(t, chainOf(t, rules, "bandwidth_priority"), `"sdw1-1-1"`, "meta priority set 1:3")

	again := model.Effective(model.Effective(c))
	if a, b := len(*model.Effective(c).PolicyRoutes), len(*again.PolicyRoutes); a != b {
		t.Errorf("%d policy routes became %d", a, b)
	}
}

func TestSteeringProblems(t *testing.T) {
	for commands, want := range map[string]string{
		"sdwan steering x line fiber":                                                          "sdwan steering x tags",
		"sdwan steering x tag nothing line fiber":                                              "sdwan steering x tags",
		"sdwan steering x bandwidth nothing line fiber":                                        "sdwan steering x bandwidths",
		"tag other number 9\nsdwan steering x tag other":                                       "sdwan steering x lines",
		"tag other number 9\nsdwan steering x tag other line dsl":                              "sdwan steering x lines",
		"tag other number 9\nsdwan steering x tag other site ghent":                            "sdwan steering x site",
		"tag other number 9\nsdwan steering x tag other line fiber quality best":               "sdwan steering x quality",
		"sdwan steering x tag voice line fiber":                                                "sdwan steering x tags",
		"sdwan steering x bandwidth video line fiber":                                          "sdwan steering x bandwidths",
		"tag other number 9\nsdwan steering x tag other line cable\nsdwan line cable disabled": "sdwan steering x lines",
	} {
		var got []string
		found := false
		for _, p := range model.Validate(config(t, sites("dubai")+classes+commands)) {
			path := strings.Join(p.Path, " ")
			got = append(got, path+": "+p.Message)
			found = found || strings.HasPrefix(path, want)
			if p.Path[0] == "policyRoutes" {
				t.Errorf("%s: nobody knows %s", commands, path)
			}
		}
		if !found {
			t.Errorf("%s\nshould be a problem at %q, got %q", commands, want, got)
		}
	}
}
