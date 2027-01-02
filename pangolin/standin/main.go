// Command standin answers Newt in tests like a Pangolin server: it hands out a
// WireGuard tunnel and passes connections to a port on to a server at the site.
// Usage: standin ADDRESS:PORT CERTIFICATE KEY SITE-ID SECRET HOST:PORT
// It serves HTTPS on that port, WireGuard on port 51820 and the site on port 8081.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"

	"github.com/gorilla/websocket"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	server = "100.89.128.1"
	site   = "100.89.128.4"
	port   = 40000 // of the target inside the tunnel
)

func main() {
	if len(os.Args) != 7 {
		log.Fatal("usage: standin ADDRESS:PORT CERTIFICATE KEY SITE-ID SECRET HOST:PORT")
	}
	address, _, err := net.SplitHostPort(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	id, secret, target := os.Args[4], os.Args[5], os.Args[6]
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		log.Fatal(err)
	}
	tun, inside, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(server)}, nil, 1280)
	if err != nil {
		log.Fatal(err)
	}
	wg := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wireguard: "))
	if err := wg.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=51820\n", hex.EncodeToString(key[:]))); err != nil {
		log.Fatal(err)
	}
	if err := wg.Up(); err != nil {
		log.Fatal(err)
	}
	go visitors(address, inside)

	http.HandleFunc("POST /api/v1/auth/newt/get-token", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ NewtID, Secret string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.NewtID != id || in.Secret != secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"token": "token", "serverVersion": "1.0.0"}})
	})
	http.HandleFunc("GET /api/v1/ws", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		c, err := new(websocket.Upgrader).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			var m struct {
				Type string `json:"type"`
				Data struct {
					ChainID   string `json:"chainId"`
					PublicKey string `json:"publicKey"`
					Error     string `json:"error"`
				} `json:"data"`
			}
			if err := c.ReadJSON(&m); err != nil {
				log.Print("the site is gone: ", err)
				return
			}
			log.Printf("%q %q", m.Type, m.Data.Error)
			switch m.Type {
			case "newt/ping/request":
				_ = c.WriteJSON(map[string]any{"type": "newt/ping/exitNodes", "data": map[string]any{"chainId": m.Data.ChainID,
					"exitNodes": []any{map[string]any{"exitNodeId": 1, "exitNodeName": "test", "endpoint": address, "weight": 1}}}})
			case "newt/wg/register":
				peer, err := base64.StdEncoding.DecodeString(m.Data.PublicKey)
				if err == nil {
					err = wg.IpcSet(fmt.Sprintf("replace_peers=true\npublic_key=%s\nallowed_ip=%s/32\n", hex.EncodeToString(peer), site))
				}
				if err != nil {
					log.Print(err)
				}
				_ = c.WriteJSON(map[string]any{"type": "newt/wg/connect", "data": map[string]any{"chainId": m.Data.ChainID,
					"endpoint": address + ":51820", "publicKey": key.PublicKey().String(), "serverIP": server, "tunnelIP": site,
					"targets": map[string]any{"tcp": []string{fmt.Sprintf("%d:%s", port, target)}, "udp": []string{}}}})
				// Such a server could ask for a shell on the machine of the connector.
				_ = c.WriteJSON(map[string]any{"type": "newt/pam/connection", "data": map[string]any{"messageId": 1, "authDaemonMode": "native", "username": "root", "niceId": "root", "caCert": "ssh-ed25519 AAAA"}})
			}
		}
	})
	log.Fatal(http.ListenAndServeTLS(os.Args[1], os.Args[2], os.Args[3], nil))
}

// visitors passes connections from the internet into the tunnel.
func visitors(address string, inside *netstack.Net) {
	l, err := net.Listen("tcp", address+":8081")
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			t, err := inside.DialContext(context.Background(), "tcp", fmt.Sprintf("%s:%d", site, port))
			if err != nil {
				log.Print(err)
				return
			}
			defer t.Close()
			var both sync.WaitGroup
			both.Go(func() { _, _ = io.Copy(t, c); _ = t.(interface{ CloseWrite() error }).CloseWrite() })
			both.Go(func() { _, _ = io.Copy(c, t); _ = c.(*net.TCPConn).CloseWrite() })
			both.Wait()
		}()
	}
}
