package vpn

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

type tailscaleNode struct {
	HostName, DNSName       string
	TailscaleIPs            []string
	AllowedIPs              []string
	CurAddr, Relay          string
	RxBytes, TxBytes        int64
	LastHandshake, LastSeen time.Time
	Online                  bool
}

type tailscaleState struct {
	BackendState, AuthURL string
	Health                []string
	Self                  tailscaleNode
	Peer                  map[string]tailscaleNode
}

// tailscale calls the local API of tailscaled.
func (m *Monitor) tailscale(ctx context.Context, method, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", m.Tailscale)
	}}
	req, err := http.NewRequestWithContext(ctx, method, "http://local-tailscaled.sock/localapi/v0/"+path, nil)
	if err != nil {
		return err
	}
	res, err := t.RoundTrip(req)
	if err != nil {
		return errors.New("the Tailscale service does not answer")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("the Tailscale service answers %s: %s", res.Status, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

func (m *Monitor) tailscaleStatus(ctx context.Context, st *api.VpnStatus, headscale bool) {
	var s tailscaleState
	if err := m.tailscale(ctx, http.MethodGet, "status", &s); err != nil {
		msg := err.Error()
		st.Error = &msg
		return
	}
	describeTailscale(s, st, headscale)
}

func describeTailscale(s tailscaleState, st *api.VpnStatus, headscale bool) {
	if len(s.Self.TailscaleIPs) > 0 {
		st.Addresses = &s.Self.TailscaleIPs
	}
	// Only a web address may become a link.
	if s.BackendState != "Running" && (strings.HasPrefix(s.AuthURL, "https://") || strings.HasPrefix(s.AuthURL, "http://")) {
		st.LoginUrl = &s.AuthURL
	}
	problem := ""
	switch s.BackendState {
	case "Running":
	case "NeedsLogin":
		problem = "This firewall is not signed in to the Tailscale network"
		if headscale {
			problem = "This firewall is not registered on the Headscale server"
		}
	case "NeedsMachineAuth":
		problem = "Approve this firewall on the admin page of the Tailscale network"
		if headscale {
			problem = "Approve this firewall on the Headscale server"
		}
	default:
		problem = strings.Join(append([]string{"Tailscale is starting"}, s.Health...), ". ")
	}
	if problem != "" {
		// The rest of its messages follow from this.
		if len(s.Health) > 0 && s.BackendState == "NeedsLogin" && st.LoginUrl == nil {
			problem += ". " + strings.Join(s.Health, ". ")
		}
		st.Error = &problem
	}
	for _, p := range s.Peer {
		name, _, _ := strings.Cut(p.DNSName, ".")
		x := api.VpnPeerStatus{Name: cmp.Or(name, p.HostName), Connected: p.Online, Addresses: append([]string{}, p.AllowedIPs...), RxBytes: p.RxBytes, TxBytes: p.TxBytes}
		if len(x.Addresses) == 0 {
			x.Addresses = append(x.Addresses, p.TailscaleIPs...)
		}
		if p.CurAddr != "" {
			x.Endpoint = &p.CurAddr
		} else if p.Relay != "" && p.Online {
			relay := "relay " + p.Relay
			x.Endpoint = &relay
		}
		if seen := p.LastHandshake; !seen.IsZero() {
			x.Since = &seen
		} else if seen := p.LastSeen; !seen.IsZero() {
			x.Since = &seen
		}
		st.Peers = append(st.Peers, x)
	}
	slices.SortFunc(st.Peers, func(a, b api.VpnPeerStatus) int { return strings.Compare(a.Name, b.Name) })
}

// askToSignIn makes tailscaled fetch an address where an administrator can add
// the firewall to the network.
func (m *Monitor) askToSignIn(ctx context.Context) {
	var s tailscaleState
	if m.tailscale(ctx, http.MethodGet, "status", &s) != nil || s.BackendState != "NeedsLogin" || s.AuthURL != "" || !m.due("tailscale sign-in") {
		return
	}
	if err := m.tailscale(ctx, http.MethodPost, "login-interactive", nil); err != nil {
		slog.Warn("cannot ask Tailscale for a sign-in", "error", err)
	}
}
