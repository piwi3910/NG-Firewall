package render_test

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestJumboFramesReachWhatCarriesThem(t *testing.T) {
	const dhcp = "\ndhcp storage start 10.9.0.10 end 10.9.0.20"
	r := render.Render(config(t, "interface storage type vlan parent eth1 vlan-id 9 mode static address 10.9.0.1/24 mtu 9000\nzone inside interface storage"+dhcp), objects.Contents{})
	has(t, net(r, "storage"), "MTUBytes=9000\n")
	has(t, net(r, "eth1"), "MTUBytes=9000\n")
	lacks(t, net(r, "eth0"), "MTUBytes")
	has(t, r.Files[render.DnsmasqFile].Content, "option:mtu,9000\n")
	r = render.Render(config(t, "interface storage type vlan parent eth1 vlan-id 9 mode static address 10.9.0.1/24\nzone inside interface storage"+dhcp), objects.Contents{})
	lacks(t, r.Files[render.DnsmasqFile].Content, "option:mtu")
	lacks(t, net(r, "eth1"), "MTUBytes")
}

func TestPPPoEWithFullPackets(t *testing.T) {
	for set, want := range map[string][2]string{"": {"mtu 1492\nmru 1492\n", ""}, " mtu 1500": {"mtu 1500\nmru 1500\n", "MTUBytes=1508\n"}} {
		r := render.Render(config(t, "interface dsl type pppoe mode none parent eth3 username u password p"+set), objects.Contents{})
		has(t, r.Files[render.PeerDir+"/kvguard-dsl"].Content, want[0])
		has(t, net(r, "eth3"), want[1])
	}
}
