package render_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const voice = `
tag voice number 7 dscp ef community 65001:7
tag bulk number 9 route-number 900
service sip protocol udp port 5060
address bulkroutes type tag tag bulk
device phone mac 02:00:00:00:00:01 address 192.168.1.50
address phones type device device phone
`

func TestTags(t *testing.T) {
	r := result(t, voice+`
tagging calls from inside service sip dscp ef tag voice
tagging far source partners destination bulkroutes tag bulk
tagging phone source phones tag voice
policy talk from inside to outside action allow tag voice tag bulk set-tag bulk
route-policy calls from inside tag voice gateway 198.18.0.1
source-nat tagged to outside tag bulk address 198.51.100.9
destination-nat tagged from outside protocol tcp port 81 target 192.168.1.9 tag voice
device-limit slow zone inside tag bulk download-mbit 5
`)
	rules := r.Ruleset([]string{"eth0", "eth1"})
	has(t, rules, `iifname { "eth1" } ip dscp { ef } udp dport { 5060 } ct mark set ct mark and 0xfffff000 or 0x7 return`,
		"@a4_partners ip daddr @a4_bulkroutes ct mark set ct mark and 0xfffff000 or 0x9 return", "ether saddr @am_phones", "ct mark and 0xfff { 7, 9 }",
		"ct mark and 0xfff == 0x7 ip dscp set ef", "ct mark and 0xfff != 0x7 ")
	loads(t, r.Ruleset(nil)) // not every machine has flow tables
}

// An object without contents must never stand for everybody.
func TestEmptyObjectsMatchNobody(t *testing.T) {
	r := result(t, voice+`
address nobody type user user admin
tagging a source nobody tag voice
tagging b destination bulkroutes tag voice
route-policy c from inside source nobody gateway 198.18.0.1
route-policy d from inside destination bulkroutes gateway 198.18.0.1
source-nat e to outside source nobody address 198.51.100.9
policy f from inside to outside action allow source nobody set-tag bulk
policy g from inside to outside action allow destination bulkroutes set-tag bulk
`)
	rules := r.Ruleset(nil)
	loads(t, rules)
	for _, l := range strings.Split(rules, "\n") {
		if (strings.Contains(l, "ct mark set ct mark and 0xfffff000") || strings.Contains(l, "198.51.100.9") || strings.Contains(l, "0x00ffffff or") && strings.Contains(l, `iifname { "eth1"`)) &&
			!strings.Contains(l, "@a") {
			t.Errorf("has no condition: %s", l)
		}
	}
}

func TestRouteTags(t *testing.T) {
	const base = voice + `
route 10.77.0.0/16 gateway 10.0.12.9 tag bulk
route 10.78.0.0/16 gateway 10.0.12.9
route 2001:db8:77::/48 gateway 2001:db8:12::9 tag voice
routing ospf interface eth2
routing isis area 49.0001
routing isis interface eth2
routing bgp as 65001 redistribute static redistribute ospf
routing bgp neighbor 10.0.12.2 as 65002 tag bulk
routing bgp neighbor 2001:db8:12::2 as 65002
`
	r := result(t, base+`
routing bgp neighbor 10.0.12.3 as 65003 accept-tag voice announce-tag bulk
routing bgp redistribute-tag bulk
routing ospf ipv6 redistribute static redistribute bgp redistribute connected redistribute-tag voice
routing isis redistribute static
`)
	f := r.Files[render.FrrFile].Content
	has(t, f,
		"bgp community-list standard tag-voice seq 5 permit 65001:7",
		"ip prefix-list static4-bulk seq 5 permit 10.77.0.0/16\n",
		"match ip address prefix-list static4-bulk\n set tag 900\n",
		"route-map accept-10.0.12.2 permit 10\n match community tag-voice\n set tag 7\nexit\nroute-map accept-10.0.12.2 permit 20\n set tag 900\nexit",
		"route-map accept-10.0.12.3 permit 10\n match community tag-voice\n set tag 7\nexit\nroute-map announce-10.0.12.3",
		"route-map announce-10.0.12.3 permit 10\n match tag 900\nexit\n",
		"route-map announce-10.0.12.2 permit 10\n match tag 7\n set community 65001:7 additive\nexit\nroute-map announce-10.0.12.2 permit 20\nexit",
		"  redistribute kernel route-map bgp-static4\n", "  redistribute ospf route-map bgp-ospf4\n")
	if vtysh, err := exec.LookPath("vtysh"); err == nil {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "frr.conf"), []byte(f), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "vtysh.conf"), nil, 0o600)
		if out, err := exec.Command(vtysh, "--config_dir", dir, "-C", "-f", filepath.Join(dir, "frr.conf")).CombinedOutput(); err != nil {
			t.Errorf("FRRouting: %v\n%s", err, out)
		}
	}
}
