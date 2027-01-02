package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func tree(t *testing.T) conf.Tree {
	t.Helper()
	x, err := conf.ToTree(engine.FirstConfig([]string{"eth0", "eth1"}))
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func do(t *testing.T, x conf.Tree, lines ...string) {
	t.Helper()
	for _, l := range lines {
		ws, err := conf.Split(l)
		if err != nil {
			t.Fatal(err)
		}
		f := map[string]func(conf.Tree, []string) error{"set": conf.Set, "delete": conf.Delete, "move": conf.Move}[ws[0]]
		if err := f(x, ws[1:]); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
}

func TestSetMakesAValidConfig(t *testing.T) {
	x := tree(t)
	do(t, x,
		"set interface lan.20 type vlan parent eth1 vlan-id 20 address 192.168.20.1/24",
		"set zone guest interface lan.20 access dns access ping",
		`set address servers value 192.168.1.10 value "192.168.1.20 - 192.168.1.30" description "My servers"`,
		"set pol guest-web from guest to outside service web action allow log",
		"set policy guest-servers from guest to inside destination servers log action deny",
		"set dhcp lan.20 start 192.168.20.100 end 192.168.20.200 reservation tv mac 00:11:22:33:44:55 address 192.168.20.5",
		"set dns host nas address 192.168.1.10",
		"move policy guest-servers before inside-to-internet",
		"set interface dsl type pppoe parent eth2 mode none username u password p request-prefix 56",
		"set interface eth2 type ethernet mode none",
		"set interface eth3 mode none",
		"set interface eth4 mode none",
		"set interface trunk type bond member eth3 member eth4 address 10.1.1.1/24",
		"set interface lan.20 prefix-from dsl",
		"set shaping dsl download-mbit 900 upload-mbit 900",
		"set dhcp lan.20 option 66 value 192.168.1.5",
		"set dhcp-relay trunk server 192.168.1.2",
		"set dns forward-domain corp.example server 192.168.1.3",
		"set dns encrypted-forwarder dns.quad9.net address 9.9.9.9",
		"set dynamic-dns home.example.com interface dsl provider cloudflare password token",
		"set mdns interface eth1",
		"set mdns interface lan.20",
		"set igmp-proxy upstream dsl downstream eth1",
		"set alert me type webhook url https://example.com/x event link",
		"delete address servers value 192.168.1.10",
		"set subnet lab prefix 10.5.0.0/24 gateway 10.5.0.1 firewall kvguard",
		"set allocation lab-dhcp subnet lab address 10.5.0.100-10.5.0.199 use dhcp",
		"set interface lan.30 type vlan parent eth1 vlan-id 30 address lab",
		"set dhcp lan.30",
		"set policy guest-lab from guest to inside destination lab-dhcp action deny",
	)
	c, err := conf.FromTree(x)
	if err != nil {
		t.Fatal(err)
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Errorf("problems: %+v", p)
	}
	if got := c.Policies[0].Name; got != "guest-servers" {
		t.Errorf("first policy is %s", got)
	}
	if p := c.Policies[2]; !model.Bool(p.Log) || p.Action != "allow" {
		t.Errorf("policy: %+v", p)
	}
}

func TestSetMakesTunnels(t *testing.T) {
	x := tree(t)
	key := model.WireguardPublic(model.NewWireguardKey())
	do(t, x,
		"set interface wg0 type wireguard mode static address 10.8.0.1/24 wireguard listen-port 51820",
		"set interface wg0 wireguard peer branch public-key "+key+" network 10.20.0.0/16 endpoint branch.example.com:51820",
		"set interface site0 type ipsec mode none ipsec remote-address 198.51.100.7 preshared-key long-enough remote-network 10.30.0.0/16",
		"set zone vpn interface wg0 interface site0",
	)
	c, err := conf.FromTree(x)
	if err != nil {
		t.Fatal(err)
	}
	model.MakeSecrets(&c)
	if p := model.Validate(c); len(p) > 0 {
		t.Errorf("problems: %+v", p)
	}
	if p := model.Peers(c.Interfaces[2]); len(p) != 1 || p[0].PublicKey != key {
		t.Errorf("peers: %+v", p)
	}
}

// Every configuration can be written as commands and read back unchanged.
func TestCommandsRebuildTheConfig(t *testing.T) {
	x := tree(t)
	do(t, x,
		`set interface dsl type pppoe parent eth0 mode none username me@isp password "a \"b\" | c ?"`,
		"set policy empty from inside to inside",
		"set route 10.0.0.0/8 gateway 192.168.1.2 metric 5",
	)
	cmds, err := conf.Commands(x, nil)
	if err != nil {
		t.Fatal(err)
	}
	empty, _ := conf.ToTree(model.Clone(model.Config{}))
	do(t, empty, cmds...)
	a, _ := conf.FromTree(x)
	b, _ := conf.FromTree(empty)
	if a, b := model.Clone(a), model.Clone(b); !reflect.DeepEqual(a, b) {
		t.Errorf("differs: %+v", model.Diff(a, b))
	}
}

func TestMistakesAreExplained(t *testing.T) {
	for _, l := range []string{"zone", "policy web action maybe", "zones x", "interface eth0 mtu big", "policy p d x", "system"} {
		if err := conf.Set(tree(t), strings.Fields(l)); err == nil {
			t.Errorf("%q was accepted", l)
		}
	}
	if err := conf.Delete(tree(t), []string{"policy", "nothing"}); err == nil {
		t.Error("deleted a policy that does not exist")
	}
}

func TestCompletion(t *testing.T) {
	c := &CLI{configuring: true, cached: tree(t)}
	do(t, c.cached, "set subnet home prefix 10.0.0.0/24")
	for line, want := range map[string]string{
		"set pol":                            "set policy ",
		"set policy web fr":                  "set policy web from ",
		"set policy web from ins":            "set policy web from inside ",
		"set policy web from inside act":     "set policy web from inside action ",
		"set policy web service https dis":   "set policy web service https disabled ",
		"set policy web action al":           "set policy web action allow ",
		"set policy web service minecraft-b": "set policy web service minecraft-bedrock ",
		"set policy web send-to po":          "set policy web send-to po",
		"set policy web way":                 "set policy web way-out ",
		"set policy web source ho":           "set policy web source home ",
		"delete zone in":                     "delete zone inside ",
		"delete zone inside acc":             "delete zone inside access ",
		"move policy inside-to-internet b":   "move policy inside-to-internet before ",
		"comm":                               "commit ",
		"run sh pol":                         "run sh policies ",
	} {
		if got, _ := c.complete(line); got != want {
			t.Errorf("%q became %q, want %q", line, got, want)
		}
	}
	// Values for hardware that is not there are not offered. What nothing tells is.
	words := func(line string) (out []string) {
		_, l := c.complete(line)
		for _, o := range l {
			out = append(out, o.Word)
		}
		return out
	}
	c.can, c.asked = []api.Capability{{Name: api.CapabilityNameMobile}, {Name: api.CapabilityNameWifi}, {Name: api.CapabilityNameGps, Available: true}}, time.Now()
	if l := words("set interface x type "); slices.Contains(l, "mobile") || slices.Contains(l, "wifi") || !slices.Contains(l, "vlan") {
		t.Errorf("types without a modem: %v", l)
	}
	if l := words("set time-source x type "); !slices.Contains(l, "gps") || !slices.Contains(l, "pulse") || !slices.Contains(l, "server") {
		t.Errorf("types of time sources: %v", l)
	}
	c.configuring = false
	for line, want := range map[string]string{
		"test pol":                              "test policy ",
		"free-address ho":                       "free-address home ",
		"show address-plan ho":                  "show address-plan home ",
		"capture eth0 pro":                      "capture eth0 protocol ",
		"capture eth0 protocol ar":              "capture eth0 protocol arp ",
		"test policy from 1.1.1.1 interface et": "test policy from 1.1.1.1 interface eth",
		"show connections port 53 pro":          "show connections port 53 protocol ",
	} {
		if got, _ := c.complete(line); got != want {
			t.Errorf("%q became %q, want %q", line, got, want)
		}
	}
	c.configuring = true
	// Too many apps to read, until something is typed.
	_, some := c.complete("set policy web app ")
	if len(some) > 60 || !slices.Contains(some, manyApps) || !slices.ContainsFunc(some, func(o Option) bool { return o.Word == "video" }) {
		t.Errorf("%d choices for an app", len(some))
	}
	if _, some = c.complete("set policy web app netfli"); len(some) != 1 || some[0].Word != "netflix" {
		t.Error(some)
	}
	_, opts := c.complete("set policy web ")
	var ws []string
	for _, o := range opts {
		ws = append(ws, o.Word)
		if o.Help == "" {
			t.Errorf("%s has no help", o.Word)
		}
	}
	if !slices.Contains(ws, "source") || slices.Contains(ws, "name") {
		t.Errorf("options: %v", ws)
	}
}

func TestNoFilesOnTheFirewall(t *testing.T) {
	c := &CLI{OnFirewall: true, Out: io.Discard}
	for _, line := range []string{"update install /etc/passwd", "save-recording x /tmp/x", "backup /tmp/x", "capture lan file /tmp/x"} {
		if _, err := c.Run(t.Context(), line); err == nil || !strings.Contains(err.Error(), "files are not available") {
			t.Errorf("%s: %v", line, err)
		}
	}
	c.configuring = true
	if _, err := c.Run(t.Context(), "load /etc/passwd"); err == nil || !strings.Contains(err.Error(), "files are not available") {
		t.Errorf("load: %v", err)
	}
	if _, err := c.Run(t.Context(), "app apply /etc/passwd"); err == nil || !strings.Contains(err.Error(), "files are not available") {
		t.Errorf("app apply: %v", err)
	}
	for _, line := range []string{"bash", "!sh", "/bin/sh", "/usr/lib/openssh/sftp-server"} {
		if _, err := c.Run(t.Context(), line); err == nil {
			t.Errorf("%s did something", line)
		}
	}
}

func TestCommitGoesBack(t *testing.T) {
	for line, want := range map[string]int{
		"commit":                             5,
		`commit comment "new rule"`:          5,
		"commit confirmed":                   5,
		`commit confirmed 20 comment "long"`: 20,
		"commit permanent":                   0,
		`com perm comment "script"`:          0,
	} {
		got := -1
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var v any = api.Draft{Revision: 7, Config: engine.FirstConfig([]string{"eth0", "eth1"})}
			if r.URL.Path == "/config/commit" {
				var q api.CommitRequest
				if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.ConfirmMinutes == nil || q.Revision != 7 {
					t.Errorf("%s sent %+v, %v", line, q, err)
				} else {
					got = *q.ConfirmMinutes
				}
				v = api.Version{Version: 2}
			}
			_ = json.NewEncoder(w).Encode(v)
		}))
		client, err := api.NewClient(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		c := &CLI{Client: client, Out: io.Discard, configuring: true}
		if _, err := c.Run(t.Context(), line); err != nil {
			t.Errorf("%s: %v", line, err)
		}
		srv.Close()
		if got != want {
			t.Errorf("%s waits %d minutes, want %d", line, got, want)
		}
	}
}

func TestRollback(t *testing.T) {
	for _, x := range []struct {
		line, sent, says string
		edits            int
	}{
		{"rollback 1", "POST /config/draft/load", "Version 4 is in the draft", 0},
		{"rollback 1 commit", "POST /config/history/4/restore 5", "Version 6 is running", 0},
		{`roll 2 com perm comment "x"`, "POST /config/history/3/restore 0", "Version 6 is running", 0},
		{"rollback 1 commit check", "", "old-name", 0},
		{"rollback 1", "", "type discard first", 2},
		{"rollback 1 commit", "", "type discard first", 2},
		{"rollback 0", "POST /config/draft/load", "Version 5 is in the draft", 2},
		{"rollback 0 commit", "", "already running", 0},
		{"rollback 7", "", "no such version", 0},
		{"rollback 1 now", "", "only commit", 0},
	} {
		sent := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			old := "old-name"
			change := api.Change{Kind: "changed", Path: []string{"system", "hostname"}, After: &old}
			d := api.Draft{Revision: 7, Config: engine.FirstConfig([]string{"eth0", "eth1"}), Changes: slices.Repeat([]api.Change{change}, x.edits)}
			if r.Method == http.MethodPost {
				sent = r.Method + " " + r.URL.Path
			}
			var v any = d
			switch {
			case r.URL.Path == "/config/history":
				v = []api.Version{{Version: 6}, {Version: 5, Current: true}, {Version: 4}, {Version: 3}}
			case strings.HasSuffix(r.URL.Path, "/restore"):
				var q api.CommitRequest
				if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.Revision != 7 {
					t.Errorf("%s sent %+v, %v", x.line, q, err)
				}
				sent += fmt.Sprintf(" %d", *q.ConfirmMinutes)
				v = api.Version{Version: 6}
			case strings.HasPrefix(r.URL.Path, "/config/history/"):
				v = api.VersionDetail{Restore: &api.RestorePreview{Changes: []api.Change{change}}}
			}
			_ = json.NewEncoder(w).Encode(v)
		}))
		client, err := api.NewClient(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		c := &CLI{Client: client, Out: &out, configuring: true}
		if _, err := c.Run(t.Context(), x.line); err != nil {
			fmt.Fprint(&out, err)
		}
		srv.Close()
		if sent != x.sent || !strings.Contains(out.String(), x.says) {
			t.Errorf("%s: sent %q, said %q", x.line, sent, out.String())
		}
	}
}

func TestNamedEntry(t *testing.T) {
	for in, want := range map[string]string{
		"address nas":          "addresses|nas|",
		"address nas to store": "addresses|nas|to store",
		"sdwan site branch":    "sdwan.sites|branch|",
		"standard out":         "standards|out|",
		"address":              "",
		"system hostname":      "",
		"sdwan":                "",
		"nothing x":            "",
	} {
		coll, name, rest, err := named(strings.Fields(in))
		if got := coll + "|" + name + "|" + strings.Join(rest, " "); (want == "") != (err != nil) || err == nil && got != want {
			t.Errorf("%s: %s, %v", in, got, err)
		}
	}
}

// Help must work in both modes, before anything was read, and when the firewall
// doesn't answer.
func TestHelpEverywhere(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	for _, configuring := range []bool{false, true} {
		for _, x := range []conf.Tree{nil, tree(t)} {
			client, err := api.NewClient(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			c := &CLI{Client: client, Out: io.Discard, configuring: configuring, cached: x}
			var ask func(before []string, cs []command)
			ask = func(before []string, cs []command) {
				for _, cmd := range cs {
					ws := append(slices.Clone(before), cmd.word)
					c.options(ws)
					c.options(append(slices.Clone(ws), "x"))
					c.options(append(slices.Clone(ws), "x", "y"))
					if len(ws) < 4 {
						ask(ws, cmd.next)
					}
				}
			}
			ask(nil, operational)
			ask(nil, configuration)
		}
	}
}

func TestShowWifiTellsWhatIsMissing(t *testing.T) {
	country := "00"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]api.WifiCard{{Name: "wlan0", State: "off", Country: &country, Roles: []api.WifiCardRoles{api.WifiCardRolesAccessPoint}, Bands: []api.WifiBand{
			{Band: "2.4", AccessPoint: true, Width: 40, Channels: []api.WifiChannel{{Number: 1, AccessPoint: true}}},
			{Band: "5", AccessPoint: true, Width: 160, Channels: []api.WifiChannel{{Number: 36}}},
			{Band: "6", Width: 160, Channels: []api.WifiChannel{{Number: 37}}},
		}}})
	}))
	defer srv.Close()
	client, err := api.NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ country, five string }{{"00", "access point: set a country first"}, {"BE", "access point: none in this country"}} {
		country = x.country
		var out strings.Builder
		if _, err := (&CLI{Client: client, Out: &out}).Run(t.Context(), "show wifi"); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"access point: 1\n", x.five, "none, only as a client"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: no %q in\n%s", x.country, want, out.String())
			}
		}
	}
}
