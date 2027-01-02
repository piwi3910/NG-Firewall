package system

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/vpn"
)

// removeWireguard deletes tunnels that are gone, before networkd may need
// their names.
func (s *System) removeWireguard(ctx context.Context, ch changes) error {
	var errs []error
	for _, p := range ch.stale {
		name, ok := strings.CutPrefix(strings.TrimSuffix(p, ".conf"), strings.TrimSuffix(render.WireguardFile(""), ".conf"))
		if ok && len(Present([]string{name})) > 0 {
			_, err := run(ctx, "", "ip", "link", "del", name)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// applyVPN brings the tunnels up to date without touching those that did not
// change.
func (s *System) applyVPN(ctx context.Context, r render.Rendered, ch changes) error {
	var errs []error
	for _, n := range r.VPN.Wireguard {
		if len(Present([]string{n})) == 0 {
			if _, err := run(ctx, "", "ip", "link", "add", n, "type", "wireguard"); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		_, err := run(ctx, "", "wg", "syncconf", n, s.Root+render.WireguardFile(n))
		errs = append(errs, err)
	}
	return errors.Join(append(errs, s.applyIPsec(ctx, r, ch))...)
}

func (s *System) vici() string { return s.Root + "/run/charon.vici" }

func (s *System) applyIPsec(ctx context.Context, r render.Rendered, ch changes) error {
	if len(r.VPN.IPsec) == 0 {
		return nil // the service is stopped
	}
	var connections, clients []string
	for _, p := range slices.Concat(ch.written, ch.stale) {
		if n, ok := strings.CutPrefix(strings.TrimSuffix(p, ".conf"), strings.TrimSuffix(render.IPsecFile(""), ".conf")); ok {
			connections = append(connections, n)
		}
	}
	// A client that was removed or has a new password must sign in again.
	for l := range strings.Lines(ch.old[render.IPsecClients]) {
		w := strings.Fields(l)
		if len(w) != 2 || !strings.HasPrefix(w[0], "eap-") {
			continue
		}
		name := strings.TrimPrefix(w[0], "eap-")
		if block, ok := r.VPN.Clients[name]; !ok || !strings.Contains(ch.old[render.IPsecClients], block) {
			clients = append(clients, name)
		}
	}
	limit, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	drop := func(name, client string) bool {
		_, known := r.VPN.Clients[client]
		return slices.Contains(connections, name) || !slices.Contains(r.VPN.IPsec, name) ||
			name == r.VPN.Users && (!known || slices.Contains(clients, client))
	}
	if err := vpn.Disconnect(limit, s.vici(), connections, drop); err != nil {
		return err
	}
	_, err := run(ctx, "", "swanctl", s.loadIPsec()...)
	return err
}

// loadIPsec are the arguments with which swanctl loads all connections.
func (s *System) loadIPsec() []string {
	args := []string{"--load-all", "--noprompt", "--uri", "unix://" + s.vici()}
	if s.Root != "" {
		args = append(args, "--file", s.Root+render.SwanctlDir+"/swanctl.conf")
	}
	return args
}
