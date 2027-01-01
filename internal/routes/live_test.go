package routes

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"
)

// TestLive shows the routes of this machine. It is for trying by hand:
//
//	ROUTES='{"Search":"protocol:bgp","Limit":5}' go test -run TestLive -v ./internal/routes
func TestLive(t *testing.T) {
	var q Query
	if json.Unmarshal([]byte(os.Getenv("ROUTES")), &q) != nil {
		t.Skip("set ROUTES")
	}
	r := Reader{Tables: map[int]string{254: "main", 10007: "red"}, Vrfs: []string{"red"}, FRR: Vtysh}
	from := time.Now()
	l, err := r.List(t.Context(), q)
	took := time.Since(from)
	b, _ := json.MarshalIndent(l, "", " ")
	t.Logf("%s\n%v %v", b, took, err)
	if a, err := netip.ParseAddr(os.Getenv("ROUTE_TO")); err == nil {
		from := time.Now()
		f, err := r.Find(t.Context(), a, os.Getenv("ROUTE_VRF"))
		b, _ := json.MarshalIndent(f, "", " ")
		t.Logf("%s\n%v %v", b, time.Since(from), err)
	}
}
