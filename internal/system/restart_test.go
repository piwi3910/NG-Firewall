package system

import (
	"slices"
	"testing"
)

func TestRiders(t *testing.T) {
	const links = `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
3: eth1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
5: eth1.20@eth1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
6: inner@eth1.20: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
7: eth0.5@eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
8: ctr-web@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
`
	if got := riders(links, "eth1"); !slices.Equal(got, []string{"eth1.20", "inner"}) {
		t.Errorf("%q ride on eth1", got)
	}
	if got := riders(links, "lo"); got != nil {
		t.Errorf("%q ride on lo", got)
	}
}
