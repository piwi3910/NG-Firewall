package vpn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func (m *Monitor) pangolinStatus(ctx context.Context, i api.Interface, st *api.VpnStatus) {
	_, program, ok := model.PublisherAddress(i)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	b, err := ask(ctx, fmt.Sprintf("http://%s:%d/metrics", program.Addr(), render.PangolinPort), "")
	if err != nil {
		st.Error = model.Ptr("The Pangolin connector does not answer")
		return
	}
	_, down := os.Stat(m.Pangolin)
	describePangolin(metrics(b), down == nil, st)
}

// metrics adds up the values of each metric in the format of Prometheus, for
// bytes apart for each direction.
func metrics(b []byte) map[string]float64 {
	out := map[string]float64{}
	s := bufio.NewScanner(bytes.NewReader(b))
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		l := s.Text()
		at := strings.LastIndexByte(l, ' ')
		if strings.HasPrefix(l, "#") || at < 0 {
			continue
		}
		v, err := strconv.ParseFloat(l[at+1:], 64)
		if err != nil {
			continue
		}
		name, labels, _ := strings.Cut(l[:at], "{")
		for _, d := range []string{"ingress", "egress"} {
			if strings.Contains(labels, `direction="`+d+`"`) {
				name += " " + d
			}
		}
		out[name] += v
	}
	return out
}

func describePangolin(m map[string]float64, tunnel bool, st *api.VpnStatus) {
	peer := api.VpnPeerStatus{Name: "Pangolin", Addresses: []string{},
		RxBytes: int64(m["newt_tunnel_bytes_total ingress"]), TxBytes: int64(m["newt_tunnel_bytes_total egress"])}
	switch {
	case m["newt_websocket_connected"] < 1:
		st.Error = model.Ptr("Not connected to the Pangolin server. It needs a policy to the server for TCP port 443, and the ID and secret of a site")
	case !tunnel:
		st.Error = model.Ptr("The Pangolin server answers, but the WireGuard tunnel to it is down. It needs a policy to the server for UDP port 51820")
	default:
		peer.Connected = true
	}
	st.Peers = append(st.Peers, peer)
}

// ngrokState is what kvguard-ngrok says about itself.
type ngrokState struct {
	Connected bool   `json:"connected"`
	Error     string `json:"error"`
	Endpoints []struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Upstream string `json:"upstream"`
		Error    string `json:"error"`
		Rx       int64  `json:"rx"`
		Tx       int64  `json:"tx"`
	} `json:"endpoints"`
}

func ngrokStatus(ctx context.Context, i api.Interface, st *api.VpnStatus) {
	_, program, ok := model.PublisherAddress(i)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var s ngrokState
	b, err := ask(ctx, fmt.Sprintf("http://%s:%d/", program.Addr(), render.NgrokPort), "")
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err != nil {
		st.Error = model.Ptr("The ngrok agent does not answer")
		return
	}
	describeNgrok(s, st)
}

func describeNgrok(s ngrokState, st *api.VpnStatus) {
	var problems []string
	if !s.Connected {
		p := "Not connected to ngrok. It needs a policy to the internet for TCP port 443, and a valid authtoken"
		if s.Error != "" {
			p += ". " + s.Error
		}
		problems = append(problems, p)
	}
	for _, e := range s.Endpoints {
		p := api.VpnPeerStatus{Name: e.Name, Connected: s.Connected && e.URL != "", Addresses: []string{e.Upstream}, RxBytes: e.Rx, TxBytes: e.Tx}
		if e.URL != "" {
			p.Endpoint = model.Ptr(e.URL)
		}
		if s.Connected && e.Error != "" {
			problems = append(problems, e.Name+": "+e.Error)
		}
		st.Peers = append(st.Peers, p)
	}
	if len(s.Endpoints) == 0 {
		st.Peers = append(st.Peers, api.VpnPeerStatus{Name: "ngrok", Connected: s.Connected, Addresses: []string{}})
	}
	if len(problems) > 0 {
		st.Error = model.Ptr(strings.Join(problems, ". "))
	}
}

type zerotierNetwork struct {
	ID                string   `json:"id"`
	Status            string   `json:"status"`
	AssignedAddresses []string `json:"assignedAddresses"`
}

type zerotierPeer struct {
	Address string `json:"address"`
	Role    string `json:"role"`
	Paths   []struct {
		Active      bool   `json:"active"`
		Preferred   bool   `json:"preferred"`
		Address     string `json:"address"`
		LastReceive int64  `json:"lastReceive"`
	} `json:"paths"`
}

func (m *Monitor) zerotierStatus(ctx context.Context, i api.Interface, st *api.VpnStatus) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var node struct {
		Address string `json:"address"`
		Online  bool   `json:"online"`
	}
	var networks []zerotierNetwork
	var peers []zerotierPeer
	token, err := os.ReadFile(filepath.Join(m.Zerotier, "authtoken.secret"))
	for path, out := range map[string]any{"/status": &node, "/network": &networks, "/peer": &peers} {
		if err != nil {
			break
		}
		var b []byte
		if b, err = ask(ctx, m.ZerotierURL+path, strings.TrimSpace(string(token))); err == nil {
			err = json.Unmarshal(b, out)
		}
	}
	if err != nil {
		st.Error = model.Ptr("The ZeroTier service does not answer")
		return
	}
	st.NodeId = model.Ptr(node.Address)
	describeZerotier(i, node.Online, networks, peers, st)
}

func describeZerotier(i api.Interface, online bool, networks []zerotierNetwork, peers []zerotierPeer, st *api.VpnStatus) {
	id := model.Str(model.Zerotier(i).NetworkId)
	n := zerotierNetwork{}
	if at := slices.IndexFunc(networks, func(n zerotierNetwork) bool { return n.ID == id }); at >= 0 {
		n = networks[at]
	}
	node, problem := model.Str(st.NodeId), ""
	switch n.Status {
	case "OK":
		accepted := []string{}
		for _, a := range n.AssignedAddresses {
			if p, err := netip.ParsePrefix(a); err == nil && !zerotierAccepts(i, p) {
				problem = fmt.Sprintf("The controller assigns %s, which is not in the managed routes to accept", a)
				continue
			}
			accepted = append(accepted, a)
		}
		if len(accepted) > 0 {
			st.Addresses = &accepted
		} else if problem == "" {
			problem = "The controller assigns no address to this firewall"
		}
	case "ACCESS_DENIED":
		problem = fmt.Sprintf("Authorize the member %s on the controller of the network", node)
	case "AUTHENTICATION_REQUIRED":
		problem = "This network asks each member for a single sign-on, which a firewall cannot do"
	case "NOT_FOUND":
		problem = "The controller does not know this network ID"
	case "PORT_ERROR":
		problem = "The ZeroTier service cannot create the interface"
	case "CLIENT_TOO_OLD":
		problem = "The controller wants a newer version of ZeroTier"
	default:
		problem = "Waiting for the controller of the network"
		if !online {
			problem = "No connection to ZeroTier. The firewall itself needs the internet on UDP port 9993"
		}
	}
	if problem != "" {
		st.Error = &problem
	}
	for _, p := range peers {
		controller := p.Address != "" && strings.HasPrefix(id, p.Address)
		if p.Role != "LEAF" && !controller { // the others are servers of ZeroTier
			continue
		}
		x := api.VpnPeerStatus{Name: p.Address, Addresses: []string{}}
		if controller { // one's own can be a root server too
			x.Name += " (controller)"
		}
		for _, l := range p.Paths {
			if !l.Active || x.Endpoint != nil && !l.Preferred {
				continue
			}
			x.Connected = true
			// ZeroTier writes address/port.
			a, port, _ := strings.Cut(l.Address, "/")
			if ip, err := netip.ParseAddr(a); err == nil {
				if n, err := strconv.ParseUint(port, 10, 16); err == nil {
					x.Endpoint = model.Ptr(netip.AddrPortFrom(ip, uint16(n)).String())
				}
			}
			if l.LastReceive > 0 {
				x.Since = model.Ptr(time.UnixMilli(l.LastReceive))
			}
		}
		st.Peers = append(st.Peers, x)
	}
	slices.SortFunc(st.Peers, func(a, b api.VpnPeerStatus) int { return strings.Compare(a.Name, b.Name) })
}

// zerotierAccepts reports whether an address of the controller is in a network
// that the configuration names.
func zerotierAccepts(i api.Interface, a netip.Prefix) bool {
	return slices.ContainsFunc(model.List(model.Zerotier(i).Networks), func(s string) bool {
		n, err := netip.ParsePrefix(s)
		return err == nil && n.Contains(a.Addr()) && n.Bits() <= a.Bits()
	})
}
