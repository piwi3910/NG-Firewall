package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// A virtual machine decides itself what it sends. So the cable of each app only takes what
// comes from its own addresses, and nothing that only the firewall may say, such as who the
// router is. Otherwise a machine could get the traffic of all others, without any policy.

// behind is the chain of tc for what may pass. wiring uses it to pass on the frames of a
// machine at a port.
const behind = "1"

// fence returns the calls of tc that make it so for link. then is what happens with what
// may pass.
func fence(link string, a render.Attachment, then string) [][]string {
	address, _, _ := strings.Cut(a.Address, "/")
	prio := 0
	tc := [][]string{{"qdisc", "replace", "dev", link, "clsact"}, {"filter", "del", "dev", link, "ingress"},
		{"filter", "del", "dev", link, "ingress", "chain", behind}}
	on := func(protocol, match string) {
		prio++
		tc = append(tc, append([]string{"filter", "add", "dev", link, "ingress", "protocol", protocol, "prio", fmt.Sprint(prio)}, strings.Fields(match)...))
	}
	for _, v := range []string{"802.1q", "802.1ad"} {
		on(v, "matchall action drop")
	}
	// Between switches, such as spanning tree.
	on("all", "flower dst_mac 01:80:c2:00:00:00/ff:ff:ff:ff:ff:f0 action drop")
	// Who gives out addresses and who is the router. The address of a machine comes from
	// Kubernetes, and no other server may answer first.
	on("ip", "flower ip_proto udp src_port 67 action drop")
	on("ip", "flower ip_proto udp dst_port 67 action drop")
	on("ipv6", "flower ip_proto udp src_port 547 action drop")
	on("ipv6", "flower ip_proto icmpv6 type 134 action drop")
	if a.Free {
		on("all", "matchall "+then)
		return tc
	}
	own := "flower src_mac " + a.MAC + " "
	// 0.0.0.0 asks whether somebody has an address already.
	on("arp", own+"arp_sha "+a.MAC+" arp_sip "+address+" "+then)
	on("arp", own+"arp_sha "+a.MAC+" arp_sip 0.0.0.0 "+then)
	on("arp", "matchall action drop")
	on("ip", own+"src_ip "+address+" "+then)
	on("ip", "matchall action drop")
	on("all", own+then)
	on("all", "matchall action drop")
	return tc
}

func applyTC(ctx context.Context, calls [][]string) error {
	for _, c := range calls {
		if _, err := call(ctx, "", "/usr/sbin/tc", c...); err != nil && c[1] != "del" {
			return err
		}
	}
	return nil
}

// Fence limits what comes out of link, the cable of an app at a bridge, and keeps it away
// from the other apps there when the policies decide between them.
func Fence(ctx context.Context, link string, a render.Attachment) error {
	unlock, err := lockCables()
	if err != nil {
		return err
	}
	defer unlock()
	apart, proxy := "off", "0"
	if a.Apart {
		// The bridge passes nothing on between such cables. The firewall answers for the
		// other apps instead, and so gets what is for them.
		apart, proxy = "on", "1"
	}
	_, err = call(ctx, "", "/usr/sbin/ip", "link", "set", "dev", link, "type", "bridge_slave", "isolated", apart)
	return errors.Join(err, applyTC(ctx, fence(link, a, "action pass")), answerFor(a.Bridge, proxy))
}

func answerFor(bridge, on string) error {
	file := filepath.Join("/proc/sys/net/ipv4/conf", bridge, "proxy_arp_pvlan")
	if b, err := os.ReadFile(file); err != nil || strings.TrimSpace(string(b)) == on {
		return err
	}
	return os.WriteFile(file, []byte(on), 0o600)
}

// fenceAll does this for all that run, such as after an update. done has what was done.
func fenceAll(ctx context.Context, all map[string]render.Attachment, done map[string]string) error {
	var errs []error
	for pod, a := range all {
		link := LinkName(pod)
		i, err := net.InterfaceByName(link)
		if err != nil || a.Bridge == "" {
			delete(done, link)
			continue
		}
		b, err := net.InterfaceByName(a.Bridge)
		if err != nil {
			continue
		}
		state := fmt.Sprint(i.Index, b.Index, a)
		if done[link] == state {
			continue
		}
		if err := Fence(ctx, link, a); err != nil {
			errs = append(errs, err)
			delete(done, link)
			continue
		}
		done[link] = state
	}
	return errors.Join(errs...)
}
