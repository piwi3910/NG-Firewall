package vpn

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestTailscaleSignIn(t *testing.T) {
	var st api.VpnStatus
	describeTailscale(tailscaleState{BackendState: "NeedsLogin", AuthURL: "https://login.example.com/a/1"}, &st, false)
	if st.LoginUrl == nil || st.Error == nil {
		t.Errorf("no way to sign in: %+v", st)
	}
	// The address comes from a server that is not ours.
	st = api.VpnStatus{}
	describeTailscale(tailscaleState{BackendState: "NeedsLogin", AuthURL: "javascript:alert(1)"}, &st, false)
	if st.LoginUrl != nil {
		t.Error("a script became a link")
	}
	st = api.VpnStatus{}
	describeTailscale(tailscaleState{BackendState: "Running", AuthURL: "https://old.example.com", Peer: map[string]tailscaleNode{
		"b": {DNSName: "phone.tail.ts.net.", Online: true, TailscaleIPs: []string{"100.64.0.2"}}, "a": {HostName: "laptop"},
	}}, &st, false)
	if st.LoginUrl != nil || st.Error != nil || len(st.Peers) != 2 || st.Peers[1].Name != "phone" || st.Peers[1].Addresses[0] != "100.64.0.2" {
		t.Errorf("%+v", st)
	}
}
