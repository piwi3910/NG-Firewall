package render_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/forward"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestProxyServer(t *testing.T) {
	off := result(t, "proxy from inside\n")
	if _, ok := off.Files[render.ForwardFile]; ok {
		t.Error("the proxy runs without being asked")
	}
	lacks(t, off.Ruleset([]string{"eth0"}), "proxy_", "proxy-", "zone != 3", "3128")

	r := result(t, "address kids type static value 192.168.1.64/26\nproxy from inside\nproxy enabled true\nproxy announce true\nproxy source kids\nproxy protocol http protocol ftp\n")
	var s forward.Settings
	if err := json.Unmarshal([]byte(r.Files[render.ForwardFile].Content), &s); err != nil {
		t.Fatal(err)
	}
	px := model.ProxyInterface("inside")
	if len(s.Zones) != 1 || s.Zones[0].Interface != px || s.Zones[0].Web != 28020 || s.Zones[0].Socks != 0 || s.Zones[0].FTP != 28022 || s.WebPort != 3128 || !s.Zones[0].DNS {
		t.Errorf("got %+v", s)
	}
	rules := r.Ruleset([]string{"eth0"})
	has(t, rules, `iifname { "eth1" } fib daddr type local ip saddr @a4_kids tcp dport 3128 redirect to :28020`,
		`iifname { "eth1" } ct status dnat tcp dport { 28020, 28022 } accept`,
		`iifname { "`+px+`" } ct original zone set 3`, "ct original zone != 3 ", "set a4_kids {", "or 0x7f000000")
	lacks(t, rules, "dport 1080")
	loads(t, r.Ruleset(nil))
	var dhcp string
	for n, f := range r.Files {
		if strings.Contains(n, "dnsmasq") {
			dhcp += f.Content
		}
	}
	has(t, dhcp, ",252,http://192.168.1.1:3128/wpad.dat")
}

func TestProxyServerUsesObjects(t *testing.T) {
	r := result(t, "app chat domain chat.example\nweb-filter kids block casino.example\nfile-type mine extension dwg member pdf\nproxy from inside enabled true web-filter kids block-app chat block-file-type mine\n")
	var s forward.Settings
	if err := json.Unmarshal([]byte(r.Files[render.ForwardFile].Content), &s); err != nil {
		t.Fatal(err)
	}
	if s.WebFilter == nil || s.WebFilter.Name != "kids" || strings.Join(s.FileTypes, " ") != "dwg pdf" || len(s.BlockApps) != 1 || len(s.Apps) != 1 {
		t.Errorf("got %+v", s)
	}
}
