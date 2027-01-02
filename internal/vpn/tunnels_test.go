package vpn

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestPangolinState(t *testing.T) {
	m := metrics([]byte(`# TYPE newt_websocket_connected gauge
newt_websocket_connected{site_id="a b"} 1
newt_tunnel_bytes_total{direction="egress",protocol="tcp"} 200
newt_tunnel_bytes_total{direction="egress",protocol="udp"} 1
newt_tunnel_bytes_total{direction="ingress",protocol="tcp"} 77
`))
	var st api.VpnStatus
	describePangolin(m, true, &st)
	if p := st.Peers[0]; st.Error != nil || !p.Connected || p.RxBytes != 77 || p.TxBytes != 201 {
		t.Errorf("%+v", st)
	}
	st = api.VpnStatus{}
	describePangolin(m, false, &st)
	if st.Error == nil || !strings.Contains(*st.Error, "51820") || st.Peers[0].Connected {
		t.Errorf("without the tunnel: %+v", st)
	}
	st = api.VpnStatus{}
	describePangolin(map[string]float64{}, false, &st)
	if st.Error == nil || !strings.Contains(*st.Error, "443") {
		t.Errorf("without the server: %+v", st)
	}
}

func TestZerotierState(t *testing.T) {
	i := api.Interface{Name: "zt0", Type: api.InterfaceTypeZerotier, Zerotier: &api.ZerotierSettings{NetworkId: model.Ptr("8056c2e21c000001"), Networks: &[]string{"10.147.17.0/24"}}}
	status, given := "OK", `"10.147.17.5/24"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-ZT1-Auth") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(map[string]string{
			"/status":  `{"address":"1122334455","online":true}`,
			"/network": `[{"id":"8056c2e21c000001","status":"` + status + `","assignedAddresses":[` + given + `]}]`,
			"/peer": `[{"address":"62f865ae71","role":"PLANET","paths":[{"active":true,"address":"50.7.252.138/9993"}]},
				{"address":"8056c2e21c","role":"LEAF","paths":[{"active":true,"preferred":true,"address":"198.51.100.9/9993","lastReceive":1700000000000}]},
				{"address":"aabbccddee","role":"LEAF","paths":[]}]`,
		}[r.URL.Path]))
	}))
	defer srv.Close()
	m := &Monitor{Zerotier: t.TempDir(), ZerotierURL: srv.URL}
	ask := func() api.VpnStatus {
		var st api.VpnStatus
		m.zerotierStatus(t.Context(), i, &st)
		return st
	}
	if st := ask(); st.Error == nil {
		t.Error("no problem without the service")
	}
	if err := os.WriteFile(filepath.Join(m.Zerotier, "authtoken.secret"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := ask()
	if st.Error != nil || *st.NodeId != "1122334455" || (*st.Addresses)[0] != "10.147.17.5/24" || len(st.Peers) != 2 {
		t.Fatalf("%+v", st)
	}
	if p := st.Peers[0]; p.Name != "8056c2e21c (controller)" || !p.Connected || *p.Endpoint != "198.51.100.9:9993" || st.Peers[1].Connected {
		t.Errorf("%+v", st.Peers)
	}
	given = `"192.168.1.5/24"`
	if st := ask(); st.Error == nil || !strings.Contains(*st.Error, "192.168.1.5/24") || st.Addresses != nil {
		t.Errorf("an address that is not accepted: %+v", st)
	}
	status = "ACCESS_DENIED"
	if st := ask(); st.Error == nil || !strings.Contains(*st.Error, "1122334455") {
		t.Errorf("without authorization: %+v", st)
	}
}

func TestNgrokState(t *testing.T) {
	var s ngrokState
	var st api.VpnStatus
	s.Error = "ERR_NGROK_105"
	describeNgrok(s, &st)
	if st.Error == nil || !strings.Contains(*st.Error, "ERR_NGROK_105") || len(st.Peers) != 1 {
		t.Errorf("%+v", st)
	}
}
