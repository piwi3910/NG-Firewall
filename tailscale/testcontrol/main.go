// Command testcontrol is a small coordination server for the traffic test. It
// asks to sign in with the browser, lets every node see all others, and has a
// relay, because Tailscale does not count as connected without one.
package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func main() {
	addr, url := os.Args[1], "http://"+os.Args[1]
	relay := derpserver.New(key.NewNode(), logger.Discard)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("tcp", net.JoinHostPort(host, "8443"))
	if err != nil {
		log.Fatal(err)
	}
	web := httptest.NewUnstartedServer(derpserver.Handler(relay))
	web.Listener.Close()
	web.Listener = l
	web.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){} // no HTTP/2
	web.StartTLS()
	region := &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{
		{Name: "1", RegionID: 1, HostName: host, IPv4: host, IPv6: "none", STUNPort: -1, DERPPort: 8443, InsecureForTests: true}}}
	s := &testcontrol.Server{
		Logf: log.Printf, RequireAuth: true, ExplicitBaseURL: url, AllOnline: true,
		DERPMap: &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: region}},
	}
	// Like an administrator that approves every offered network.
	go func() {
		known := map[key.NodePublic]string{}
		for range time.Tick(time.Second) {
			for _, n := range s.AllNodes() {
				var routes []netip.Prefix
				if n.Hostinfo.Valid() {
					routes = n.Hostinfo.RoutableIPs().AsSlice()
				}
				if now := fmt.Sprint(routes); known[n.Key] != now {
					known[n.Key] = now
					s.SetSubnetRoutes(n.Key, routes)
				}
			}
		}
	}()
	// Opening the address of a sign-in is enough to complete it.
	http.HandleFunc("/auth/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, s.CompleteAuth(url+r.URL.Path))
	})
	http.Handle("/", s)
	log.Fatal(http.ListenAndServe(addr, nil))
}
