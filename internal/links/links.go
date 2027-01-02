// Package links finds out why an interface does not work, in words for the
// administrator.
package links

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Live is an interface as Linux has it.
type Live struct {
	Up        bool // has a carrier
	Addresses []string
}

// Now reads the interfaces of the machine.
func Now() map[string]Live {
	out := map[string]Live{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		l := Live{Up: i.Flags&net.FlagRunning != 0}
		if as, err := i.Addrs(); err == nil {
			for _, a := range as {
				l.Addresses = append(l.Addresses, a.String())
			}
		}
		out[i.Name] = l
	}
	return out
}

// Problems tells what is wrong with the interfaces of c, by name.
func Problems(ctx context.Context, c model.Config, live map[string]Live) map[string]string {
	return problems(c, live, func(name string) string { return journal(ctx, "kvguard-pppoe@"+name+".service") })
}

func problems(c model.Config, live map[string]Live, log func(name string) string) map[string]string {
	out := map[string]string{}
	for _, i := range c.Interfaces {
		if i.Type != api.InterfaceTypePppoe || live[i.Name].Up || model.InterfaceOff(c, i.Name) {
			continue
		}
		parent := model.Str(i.Parent)
		if l, ok := live[parent]; !ok {
			out[i.Name] = fmt.Sprintf("%s, which carries this connection, is not there", parent)
		} else if !l.Up {
			out[i.Name] = fmt.Sprintf("%s, which carries this connection, has no link. Check the cable and the modem", parent)
		} else {
			out[i.Name] = pppoe(log(i.Name), parent)
		}
	}
	sameNetwork(c, live, out)
	noZone(c, live, out)
	return out
}

// noZone finds networks in use that no policy can name.
func noZone(c model.Config, live map[string]Live, out map[string]string) {
	in := map[string]bool{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			in[i] = true
		}
	}
	for _, i := range c.Interfaces {
		switch i.Type {
		case api.InterfaceTypeEthernet, api.InterfaceTypeWifi, api.InterfaceTypeVlan, api.InterfaceTypeBridge, api.InterfaceTypeBond, api.InterfaceTypePppoe:
		default:
			continue
		}
		if used := !model.Unaddressed(i); used && live[i.Name].Up && !in[i.Name] && out[i.Name] == "" {
			out[i.Name] = "This interface is in no zone, so nothing passes. Add it to one on the page Zones"
		}
	}
}

// sameNetwork finds networks that a provider or another router gave out while
// they are in use on another interface already. The fixed ones are compared
// before a commit.
func sameNetwork(c model.Config, live map[string]Live, out map[string]string) {
	vrf := model.VrfOf(c)
	for _, i := range c.Interfaces {
		if i.Mode != api.InterfaceModeDhcp {
			continue
		}
		for _, a := range networks(live[i.Name].Addresses) {
			for _, o := range c.Interfaces {
				if o.Name == i.Name || vrf[o.Name] != vrf[i.Name] || out[i.Name] != "" {
					continue
				}
				if o.Mode == api.InterfaceModeDhcp && o.Name > i.Name {
					continue // said once, at the later one
				}
				if slices.ContainsFunc(networks(live[o.Name].Addresses), a.Overlaps) {
					out[i.Name] = fmt.Sprintf("The network here, %s, is also in use on %s, so traffic gets lost. Give %s another network", a, o.Name, o.Name)
				}
			}
		}
	}
}

func networks(addresses []string) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() && !p.IsSingleIP() && !p.Addr().IsLinkLocalUnicast() {
			out = append(out, p.Masked())
		}
	}
	return out
}

// journal returns the last lines of a service, oldest first.
func journal(ctx context.Context, unit string) string {
	out, _ := exec.CommandContext(ctx, "journalctl", "--unit", unit, "--lines", "80", "--since", "-15min", "--output", "cat", "--quiet", "--no-pager").Output()
	return string(out)
}

var (
	// What the provider says about a refused password, as in
	// "CHAP authentication failed: E=691 Authentication failure".
	refused = regexp.MustCompile(`(?:CHAP|PAP) authentication failed(?:: *(.*\S))?`)
	service = regexp.MustCompile(`PAD[OS]: (?:System|Generic|Service-Name)-Error: *(.*\S)`)
)

// pppoe reads the reason from what pppd wrote. The newest one counts.
func pppoe(log, parent string) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	slices.Reverse(lines)
	for n, l := range lines {
		switch {
		case refused.MatchString(l):
			said := refused.FindStringSubmatch(l)[1]
			// The line with the words of the provider can come first.
			if said == "" && n+1 < len(lines) {
				if m := refused.FindStringSubmatch(lines[n+1]); m != nil {
					said = m[1]
				}
			}
			return "The provider refuses the user name or password" + quoted(said)
		case service.MatchString(l):
			return "The provider refuses the connection" + quoted(service.FindStringSubmatch(l)[1])
		case strings.Contains(l, "Timeout waiting for PADO"):
			return fmt.Sprintf("Nothing answers on %s. Check that the modem passes PPPoE on (bridge mode), and whether the provider wants a VLAN", parent)
		case strings.Contains(l, "Timeout waiting for PADS"):
			return "The provider answers but does not open a session. An earlier session can still be open there, which ends after some minutes"
		case strings.Contains(l, "timeout sending Config-Requests"):
			return "The provider opens a session but then stops answering"
		}
	}
	return "Connecting"
}

func quoted(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return ""
	}
	return fmt.Sprintf(". It says: %.200s", s)
}
