package system

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/vpn"
)

// RestartInterface takes an interface down and up again. What dials or has a service of its
// own starts that again instead. Dial does so for a provider.
func (s *System) RestartInterface(ctx context.Context, i api.Interface, dial func(ctx context.Context, name string) error) error {
	if !s.Services {
		return nil
	}
	restart := func(unit string) error {
		_, err := run(ctx, "", "systemctl", "restart", unit)
		return err
	}
	switch i.Type {
	case api.InterfaceTypePppoe, api.InterfaceTypeMobile:
		return dial(ctx, i.Name)
	case api.InterfaceTypeTailscale:
		return restart(render.TailscaleUnit)
	case api.InterfaceTypeOpenvpn:
		return restart(render.OpenvpnUnit(i.Name))
	case api.InterfaceTypeCloudflared:
		return restart(render.CloudflaredUnit)
	case api.InterfaceTypeZerotier:
		return restart(render.ZerotierUnit)
	case api.InterfaceTypePangolin:
		return restart(render.PangolinUnit)
	case api.InterfaceTypeNgrok:
		return restart(render.NgrokUnit)
	case api.InterfaceTypeIpsec:
		return s.restartIPsec(ctx, i.Name)
	}
	if len(Present([]string{i.Name})) == 0 {
		return fmt.Errorf("%s does not exist", i.Name)
	}
	// Interfaces on top of it, such as VLANs, go down with it.
	above := s.above(ctx, i.Name)
	if _, err := run(ctx, "", "ip", "link", "set", "dev", i.Name, "down"); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second): // for the other end to notice
	}
	// Whatever happened, it must not stay down.
	up, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, err := run(up, "", "ip", "link", "set", "dev", i.Name, "up")
	errs := []error{err}
	for _, n := range above {
		_, err := run(up, "", "ip", "link", "set", "dev", n, "up")
		errs = append(errs, err)
	}
	// Linux forgot the routes, and IPv6 addresses.
	for _, n := range append([]string{i.Name}, above...) {
		if _, err := run(up, "", "networkctl", "reconfigure", n); err != nil && !strings.Contains(err.Error(), "unmanaged") {
			errs = append(errs, err)
		}
	}
	if i.Type == api.InterfaceTypeWifi {
		for _, u := range []string{"kvguard-wifi-ap@", "kvguard-wifi-client@"} {
			_, err := run(up, "", "systemctl", "try-restart", u+i.Name+".service")
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// above lists the interfaces that are up and ride on name, from the bottom up.
func (s *System) above(ctx context.Context, name string) []string {
	out, err := run(ctx, "", "ip", "-o", "link", "show", "up")
	if err != nil {
		return nil
	}
	return riders(out, name)
}

func riders(links, name string) []string {
	var found []string
	for next := []string{name}; len(next) > 0; next = next[1:] {
		for l := range strings.Lines(links) {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			n, on, ok := strings.Cut(strings.TrimSuffix(f[1], ":"), "@")
			if ok && on == next[0] && !slices.Contains(found, n) {
				found, next = append(found, n), append(next, n)
			}
		}
	}
	return found
}

// restartIPsec ends a connection and starts it afresh.
func (s *System) restartIPsec(ctx context.Context, name string) error {
	limit, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := vpn.Disconnect(limit, s.vici(), []string{name}, func(n, _ string) bool { return n == name }); err != nil {
		return err
	}
	_, err := run(ctx, "", "swanctl", s.loadIPsec()...)
	return err
}
