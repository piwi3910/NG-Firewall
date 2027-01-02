package render_test

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

var keys = map[string]string{"hq": model.NewWireguardKey(), "hq2": model.NewWireguardKey(), "dubai": model.NewWireguardKey(), "ghent": model.NewWireguardKey()}

func pub(site string) string { return model.WireguardPublic(keys[site]) }

// sites sets up the firewall of the site own, in a company with two hubs and
// two other sites that also connect directly.
func sites(own string) string {
	return `
zone sites
sdwan name ` + own + ` private-key ` + keys[own] + ` zone sites
sdwan line fiber interface eth3 gateway 198.18.0.1 number 1 target 9.9.9.9
sdwan line cable interface eth0 number 2 target 9.9.9.9 weight 3
sdwan quality voice latency-ms 150 loss-percent 2
sdwan site hq public-key ` + pub("hq") + ` hub 1 network 10.1.0.0/16
sdwan site hq line 1 address hq.example.com
sdwan site hq line 2 address 203.0.113.9
sdwan site hq2 public-key ` + pub("hq2") + ` hub 2 network 10.4.0.0/16
sdwan site hq2 line 1 address 203.0.113.77
sdwan site dubai public-key ` + pub("dubai") + ` direct network 192.168.1.0/24
sdwan site dubai line 1 address 198.18.0.2
sdwan site dubai line 2
sdwan site ghent public-key ` + pub("ghent") + ` direct network 10.3.0.0/16 network 2001:db8:3::/48
sdwan site ghent line 1
`
}

const steered = `
route-policy calls from inside line cable line fiber prefer latency quality voice
route-policy through-hq from inside source partners site hq
route-policy both from inside destination partners line fiber line cable prefer share strict
`

// queue is what not every kernel has.
var queue = regexp.MustCompile(`queue flags bypass to (symhash mod [0-9]+ offset )?[0-9]+`)

// loads checks that the kernel takes the rules, where that is possible.
func loads(t *testing.T, scripts ...string) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Log("the rules were not loaded, which needs root")
		return
	}
	cmd := exec.Command("unshare", "-n", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(queue.ReplaceAllString(strings.Join(scripts, "\n"), "accept"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("nft: %v\n%.3000s", err, out)
	}
}

func TestOverlay(t *testing.T) {
	r := result(t, sites("dubai"))
	hub := r.Files[render.WireguardFile("sdw1-1-2")].Content
	// Dubai is an ordinary site for the hub, so the hub has group 0 for it.
	has(t, hub, "PublicKey = "+pub("hq"), "AllowedIPs = 0.0.0.0/0, ::/0", "ListenPort = 51917", "Endpoint = 203.0.113.9:51904", "FwMark = 0x")
	site := r.Files[render.WireguardFile("sdw0-1-1")].Content
	has(t, site, "PublicKey = "+pub("ghent"), "10.3.0.0/16", "ListenPort = 51900")
	lacks(t, site, "Endpoint", pub("hq"))
	if _, ok := r.Files[render.WireguardFile("sdw0-2-1")]; ok {
		t.Error("neither side has an address on this pair of lines")
	}
	has(t, network(r, "sdw0-1-1.network"), "Address=fd6e:6766:", "Table=20")
	lacks(t, network(r, "sdw0-1-1.network"), "Destination=10.3.0.0/16") // follows the measurements
	rules := r.Ruleset(nil)
	has(t, rules, "udp dport 51917 accept", "icmpv6 type echo-request accept", "chain route_moved")
	loads(t, rules)

	// Both sides agree on the ports and addresses.
	c := config(t, sites("hq"))
	for _, l := range model.Overlay(c) {
		if l.Name != "sdw0-2-1" {
			continue
		}
		has(t, r.Files[render.WireguardFile("sdw1-1-2")].Content, "ListenPort = "+strings.Split(l.Peers[0].Endpoint, ":")[1])
		has(t, network(r, "sdw1-1-2.network"), "Address="+l.Peers[0].Address.String())
		if len(l.Peers) != 1 { // Ghent has no address, but the hub has
			has(t, l.Peers[1].Site.Name, "ghent")
		}
	}
	has(t, result(t, sites("hq")).Ruleset(nil), `iifname { "sdw2-1-1", "sdw2-2-1" } oifname { "sdw2-1-1", "sdw2-2-1" } drop`)
}

func TestSteering(t *testing.T) {
	c := config(t, sites("dubai")+steered)
	for _, p := range model.Validate(c) {
		t.Errorf("problem at %s: %s", strings.Join(p.Path, " "), p.Message)
	}
	r := render.Render(c, objects.Contents{})
	cable, fiber := render.Way{Line: "cable", Weight: 3}, render.Way{Line: "fiber", Weight: 1}
	s := render.Steering{
		Routes: map[string]render.Choice{
			"calls": {
				Sites:     map[string][]render.Way{"hq": {{Line: "cable", Tunnel: "sdw1-2-1", Weight: 3}}, "ghent": {{Line: "fiber", Tunnel: "sdw0-1-1", Weight: 1}}},
				Internet4: []render.Way{cable},
			},
			"through-hq": {Everything: []render.Way{{Line: "fiber", Tunnel: "sdw1-1-1", Weight: 1}}},
			"both":       {Internet4: []render.Way{fiber, cable}, Internet6: []render.Way{cable}},
		},
		Dead: []render.Dead{{Tunnel: "sdw1-1-2"}, {Tunnel: "sdw0-1-1", Site: "ghent"}},
	}
	*r.Steering = s
	rules := r.Ruleset(nil)
	calls := rules[strings.Index(rules, "chain steer_calls"):]
	calls = calls[:strings.Index(calls, "\n  }\n")]
	has(t, calls, "ip daddr { 10.1.0.0/16 } ct mark set", "ip6 daddr { 2001:db8:3::/48 } ct mark set", "ip daddr { 10.4.0.0/16 } return")
	has(t, rules, "goto steer_calls", "symhash mod 4 < 1 ct mark set", "ct direction reply", "ct original ip saddr { 10.3.0.0/16 } accept",
		"ct status and snat == 0", `iifname "sdw0-1-1"`)
	script := render.SteerScript(c, s)
	has(t, script, "flush chain inet kvguard steer_calls", "flush chain inet kvguard route_moved")
	loads(t, rules, script)
}

// A connection on a line in use must stay there, also when that line is only
// for IPv6.
func TestLineForIPv6IsNotLeft(t *testing.T) {
	moved := func(choice render.Choice) string {
		c := config(t, `
interface eth3 address 2001:db8:3::2/64
sdwan line four interface eth0 target 9.9.9.9
sdwan line six interface eth3 gateway 2001:db8:3::1 target 2001:db8:9::9
route-policy all from inside line four line six
`)
		for _, p := range model.Validate(c) {
			t.Errorf("problem at %s: %s", strings.Join(p.Path, " "), p.Message)
		}
		return render.SteerScript(c, render.Steering{Routes: map[string]render.Choice{"all": choice}})
	}
	four, six := []render.Way{{Line: "four", Weight: 1}}, []render.Way{{Line: "six", Weight: 1}}
	lacks(t, moved(render.Choice{Internet4: four, Internet6: six}), "jump route_new")
	has(t, moved(render.Choice{Internet4: four}), "jump route_new")
}

// Without a choice, nothing of a strict policy route may take another line.
func TestStrictWithoutChoice(t *testing.T) {
	c := config(t, sites("dubai")+"route-policy safe from inside line fiber strict\nroute-policy easy from inside line fiber\n")
	r := render.Render(c, objects.Contents{})
	rules := r.Ruleset(nil)
	chain := func(name string) string {
		s := rules[strings.Index(rules, "chain "+name+" {"):]
		return s[:strings.Index(s, "\n  }\n")]
	}
	has(t, chain("steer_safe"), "ip daddr { 10.1.0.0/16", "} drop", "meta nfproto ipv4 fib daddr oifname", "meta nfproto ipv6 fib daddr oifname")
	lacks(t, chain("steer_easy"), "drop", "ct mark set")
	loads(t, rules)
}

func TestSdwanProblems(t *testing.T) {
	good := sites("dubai")
	for commands, want := range map[string]string{
		"sdwan line dsl interface eth9":                                    "sdwan lines dsl interface",
		"sdwan line dsl interface eth2":                                    "sdwan lines dsl gateway",
		"sdwan line dsl interface eth2 gateway 198.18.0.1":                 "sdwan lines dsl gateway",
		"sdwan line dsl interface eth0":                                    "sdwan lines dsl interface",
		"sdwan line fiber number 2":                                        "sdwan lines cable number",
		"sdwan line fiber target example.com":                              "sdwan lines fiber targets",
		"sdwan quality bad":                                                "sdwan qualities bad",
		"sdwan site hq2 hub 1":                                             "sdwan sites hq2 hub",
		"sdwan site ghent hub 3":                                           "sdwan sites ghent lines",
		"sdwan site ghent network 10.1.2.0/24":                             "sdwan sites ghent networks",
		"sdwan site ghent network 0.0.0.0/0":                               "sdwan sites ghent networks",
		"sdwan site ghent public-key " + pub("hq"):                         "sdwan sites ghent publicKey",
		"sdwan site dubai public-key " + pub("hq"):                         "sdwan sites dubai publicKey",
		"sdwan zone nowhere":                                               "sdwan zone",
		"interface sdw0-1-1 type ethernet mode none":                       "interfaces sdw0-1-1",
		"interface w type wireguard mode none wireguard listen-port 51900": "sdwan port",
		"route-policy a from inside line dsl":                              "policyRoutes a lines",
		"route-policy a from inside line fiber interface eth0":             "policyRoutes a lines",
		"route-policy a from inside line fiber normal":                     "policyRoutes a normal",
		"route-policy a from inside site ghent":                            "policyRoutes a site",
		"route-policy a from inside line fiber quality x":                  "policyRoutes a quality",
		"route-policy a from inside gateway 198.18.0.1 quality voice":      "policyRoutes a lines",
	} {
		var got []string
		found := false
		for _, p := range model.Validate(config(t, good+commands)) {
			path := strings.Join(p.Path, " ")
			got = append(got, path+": "+p.Message)
			found = found || strings.HasPrefix(path, want)
		}
		if !found {
			t.Errorf("%s\nshould be a problem at %q, got %q", commands, want, got)
		}
	}
	for _, p := range model.Validate(config(t, good)) {
		t.Errorf("a good configuration has a problem: %v", p)
	}
}
