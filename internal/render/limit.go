package render

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// Speed limits for devices drop what is more than a device may use, which
// makes the sender slow down. Every packet has to be counted, so the
// connections of limited devices stay off the fast path. This mark tells.
const (
	limitedMark = 0x00200000
	unlimited   = "meta mark and 0x00200000 == 0 "
)

const (
	// A device may use what it saved up in this part of a second. With less,
	// one connection does not reach the speed.
	burstPerSecond = 4
	// The kernel hands over many packets as one. A smaller burst would drop
	// them always.
	minBurst = 256 << 10
	// How long an address belongs to a device that sends nothing.
	learnedFor = "10m"
)

func over(mbit int) string {
	rate := int64(mbit) * 125000
	return fmt.Sprintf("rate over %d bytes/second burst %d bytes", rate, max(rate/burstPerSecond, minBurst))
}

type direction struct {
	name  string // up is what a device sends
	addr  string // the field with the address of the device
	mbit  func(api.DeviceLimit) *int
	zones func(n *nft, interfaces []string) []string // matches the interface of the device
	with  func(n *nft, interfaces []string) []string // and the one at the other side
}

func toInterfaces(_ *nft, interfaces []string) []string {
	if len(interfaces) == 0 {
		return nil
	}
	return []string{"oifname " + quoted(interfaces) + " "}
}

func fromInterfaces(n *nft, interfaces []string) []string { return from(n.vrfOf, interfaces) }

var directions = []direction{
	{"up", "saddr", func(l api.DeviceLimit) *int { return l.UploadMbit }, fromInterfaces, toInterfaces},
	{"down", "daddr", func(l api.DeviceLimit) *int { return l.DownloadMbit }, toInterfaces, fromInterfaces},
}

func learnedSet(v4 bool, device string) string {
	if v4 {
		return "at4_" + device
	}
	return "at6_" + device
}

// limitedDevices lists the devices that limits name.
func limitedDevices(c model.Config) []api.Device {
	var out []api.Device
	for _, d := range c.Devices {
		if slices.ContainsFunc(model.ActiveLimits(c), func(l api.DeviceLimit) bool { return slices.Contains(model.List(l.Devices), d.Name) }) {
			out = append(out, d)
		}
	}
	return out
}

func limitObjects(c model.Config) []string {
	var out []string
	for _, l := range model.ActiveLimits(c) {
		out = append(out, model.List(l.Addresses)...)
	}
	return out
}

func macsOf(d api.Device) []string {
	var out []string
	for _, m := range model.List(d.Macs) {
		if mac, err := net.ParseMAC(m); err == nil {
			out = append(out, mac.String())
		}
	}
	return out
}

func (n *nft) interfacesOf(zones map[string]api.Zone, names *[]string) []string {
	var out []string
	for _, z := range model.List(names) {
		out = append(out, zones[z].Interfaces...)
		if z == Nat64Zone(n.c) {
			out = append(out, model.Nat64Interface)
		}
	}
	return out
}

// limits writes the chains that hold devices at their speed.
func (n *nft) limits(zones map[string]api.Zone) {
	ls := model.ActiveLimits(n.c)
	if len(ls) == 0 {
		return
	}
	devices := limitedDevices(n.c)
	byName := map[string]api.Device{}
	// Answers carry only the IP address of a device, so the kernel remembers
	// which addresses each hardware address uses.
	var learn []string
	for _, d := range devices {
		byName[d.Name] = d
		macs := macsOf(d)
		if len(macs) == 0 {
			continue
		}
		for _, v4 := range []bool{true, false} {
			ip, typ := "ip6", "ipv6_addr"
			if v4 {
				ip, typ = "ip", "ipv4_addr"
			}
			n.line("  set %s { type %s; flags dynamic,timeout; timeout %s; size 256; }", learnedSet(v4, d.Name), typ, learnedFor)
			learn = append(learn, fmt.Sprintf("ether saddr { %s } update @%s { %s saddr }", strings.Join(macs, ", "), learnedSet(v4, d.Name), ip))
		}
	}
	for _, dir := range directions {
		var rules []string
		if dir.name == "up" {
			rules = learn
		}
		for _, l := range ls {
			with := []string{""}
			if len(model.List(l.With)) > 0 {
				with = dir.with(n, n.interfacesOf(zones, l.With))
			}
			add := func(who, chain string) {
				for _, w := range with {
					rules = append(rules, w+who+"goto "+chain)
				}
			}
			mbit := dir.mbit(l)
			for _, name := range model.List(l.Devices) {
				d, chain := byName[name], fmt.Sprintf("limit_%s_%s.%s", dir.name, l.Name, name)
				if mbit != nil {
					n.line("  limit %s { %s; }", chain, over(*mbit))
				}
				n.line("  chain %s {", chain)
				if mbit != nil {
					n.line(`    limit name "%s" drop`, chain)
				}
				n.line("    meta mark set meta mark or %#x", limitedMark)
				n.line("  }")
				if macs := macsOf(d); len(macs) > 0 {
					if dir.name == "up" {
						add("ether saddr { "+strings.Join(macs, ", ")+" } ", chain)
					} else {
						add("ip daddr @"+learnedSet(true, name)+" ", chain)
						add("ip6 daddr @"+learnedSet(false, name)+" ", chain)
					}
				}
				for _, a := range model.List(d.Addresses) {
					if ip, err := netip.ParseAddr(a); err == nil {
						family := "ip6"
						if ip.Is4() {
							family = "ip"
						}
						add(fmt.Sprintf("%s %s %s ", family, dir.addr, ip), chain)
					}
				}
			}
			if len(model.List(l.Addresses))+len(model.List(l.Zones)) == 0 {
				continue
			}
			// Here every address has its own account.
			chain := "limit_" + dir.name + "_" + l.Name
			if mbit != nil {
				n.line("  set %s.4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }", chain)
				n.line("  set %s.6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65535; }", chain)
			}
			n.line("  chain %s {", chain)
			if mbit != nil {
				n.line("    update @%s.4 { ip %s limit %s } drop", chain, dir.addr, over(*mbit))
				n.line("    update @%s.6 { ip6 %s limit %s } drop", chain, dir.addr, over(*mbit))
			}
			n.line("    meta mark set meta mark or %#x", limitedMark)
			n.line("  }")
			for _, o := range model.List(l.Addresses) {
				add(fmt.Sprintf("ip %s @%s ", dir.addr, setName(true, o)), chain)
				add(fmt.Sprintf("ip6 %s @%s ", dir.addr, setName(false, o)), chain)
			}
			for _, z := range dir.zones(n, n.interfacesOf(zones, l.Zones)) {
				add(z, chain)
			}
		}
		n.line("  chain limit_%s {", dir.name)
		for _, r := range rules {
			n.line("    %s", r)
		}
		n.line("  }")
	}
}
