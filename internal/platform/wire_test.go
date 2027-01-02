package platform

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// test/e2e has the same rules with real traffic.
func TestWiring(t *testing.T) {
	a, b := plug{"ctr-a", "52:54:00:00:00:0a", render.Attachment{MAC: "52:54:00:00:00:0a", Address: "192.0.2.10/24"}}, plug{"ctr-b", "52:54:00:00:00:0b", render.Attachment{MAC: "52:54:00:00:00:0b", Address: "192.0.2.11/24"}}
	rules, tc := wiring("eth1", "02:00:00:00:00:01", []plug{a, b})
	for _, want := range []string{"delete table netdev kvguard-plugs-eth1\n", `hook ingress device "eth1"`, `hook egress device "eth1"`, `ether daddr 52:54:00:00:00:0a fwd to "ctr-a"`,
		`dup to "ctr-b"`, "{ 8021q, 8021ad } return", "ether saddr { 52:54:00:00:00:0a, 52:54:00:00:00:0b } return"} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q in\n%s", want, rules)
		}
	}
	var calls []string
	for _, c := range tc {
		calls = append(calls, strings.Join(c, " "))
	}
	for _, want := range []string{"dev ctr-a ingress protocol all chain 1 prio 2 flower src_mac 52:54:00:00:00:0a dst_mac 52:54:00:00:00:0b action mirred egress redirect dev ctr-b", "ip_proto udp dst_port 67 action drop", "arp_sip 192.0.2.10 action goto chain 1", "src_ip 192.0.2.10 action goto chain 1"} {
		if !slices.ContainsFunc(calls, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("no %q in\n%s", want, strings.Join(calls, "\n"))
		}
	}
	if last := calls[len(calls)-1]; !strings.HasSuffix(last, "matchall action drop") {
		t.Errorf("a machine can take another hardware address: %s", last)
	}
}

func TestLease(t *testing.T) {
	file := filepath.Join(t.TempDir(), "3")
	read := func(s string) Lease {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := readLease(file)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := read("# This is private data. Do not parse.\nADDRESS=10.1.2.3\nNETMASK=255.255.254.0\nROUTER=10.1.2.1 10.1.2.2\nDNS=9.9.9.9 1.1.1.1\n")
	if l.Network.String() != "10.1.2.3/23" || l.Router != "10.1.2.1" || len(l.DNS) != 2 {
		t.Errorf("%+v", l)
	}
	if l = read("ADDRESS=10.1.2.3\nNETMASK=255.255.255.0\nROUTER=10.1.2.1\n"); len(l.DNS) != 1 || l.DNS[0] != "10.1.2.1" {
		t.Errorf("%+v", l)
	}
	if err := os.WriteFile(file, []byte("ADDRESS=10.1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLease(file); err == nil {
		t.Error("a lease without a network")
	}
}
