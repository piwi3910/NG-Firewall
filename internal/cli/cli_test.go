package cli

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/conf"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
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
		"delete address servers value 192.168.1.10",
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
	for line, want := range map[string]string{
		"set pol":                          "set policy ",
		"set policy web fr":                "set policy web from ",
		"set policy web from ins":          "set policy web from inside ",
		"set policy web from inside act":   "set policy web from inside action ",
		"set policy web service https lo":  "set policy web service https log ",
		"set policy web action al":         "set policy web action allow ",
		"delete zone in":                   "delete zone inside ",
		"delete zone inside acc":           "delete zone inside access ",
		"move policy inside-to-internet b": "move policy inside-to-internet before ",
		"comm":                             "commit ",
		"run sh pol":                       "run sh policies ",
	} {
		if got, _ := c.complete(line); got != want {
			t.Errorf("%q became %q, want %q", line, got, want)
		}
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
