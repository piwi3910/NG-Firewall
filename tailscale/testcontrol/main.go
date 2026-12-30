// Command testcontrol is a small coordination server for the traffic test. It
// asks to sign in with the browser, lets every node see all others, and offers
// no relay.
package main

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
)

func main() {
	addr, url := os.Args[1], "http://"+os.Args[1]
	s := &testcontrol.Server{
		Logf: log.Printf, RequireAuth: true, ExplicitBaseURL: url, AllOnline: true,
		DERPMap: &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}},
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
