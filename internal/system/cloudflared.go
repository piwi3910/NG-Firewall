package system

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/render"
)

const cloudflaredNS = "ngfw-cloudflared"

// cloudflared prepares the network namespace of the Cloudflare Tunnel and the
// interface that leads there. The service starts after this.
func (s *System) cloudflared(ctx context.Context, r render.Rendered, ch changes) error {
	var errs []error
	try := func(args ...string) {
		_, err := run(ctx, "", "ip", args...)
		errs = append(errs, err)
	}
	for _, p := range ch.stale {
		if name, ok := strings.CutPrefix(p, render.CloudflaredLink); ok && len(Present([]string{name})) > 0 {
			try("link", "del", name)
		}
	}
	c := r.VPN.Cloudflared
	if c == nil {
		return errors.Join(errs...)
	}
	if _, err := run(ctx, "", "ip", "netns", "exec", cloudflaredNS, "true"); err != nil {
		try("netns", "add", cloudflaredNS)
	}
	if len(Present([]string{c.Name})) == 0 {
		try("link", "add", c.Name, "type", "veth", "peer", "name", "eth0", "netns", cloudflaredNS)
	}
	in := func(args ...string) { try(append([]string{"-n", cloudflaredNS}, args...)...) }
	in("link", "set", "lo", "up")
	in("addr", "flush", "dev", "eth0")
	in("addr", "add", c.Program.String(), "dev", "eth0")
	in("link", "set", "eth0", "up")
	in("route", "replace", "default", "via", c.Own.Addr().String())
	// Only the firewall may ask for its state.
	rules := fmt.Sprintf(`table inet ngfw
delete table inet ngfw
table inet ngfw {
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ip saddr %s accept
  }
}
`, c.Own.Addr())
	_, err := run(ctx, rules, "ip", "netns", "exec", cloudflaredNS, "nft", "-f", "-")
	return errors.Join(append(errs, err)...)
}
