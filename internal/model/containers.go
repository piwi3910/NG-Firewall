package model

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var (
	containerRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$`)
	imageRE     = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[0-9a-f]{64})?$`)
	appRE       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(/[a-z0-9]([a-z0-9-]*[a-z0-9])?)?$`)
	settingRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,254}$`)
)

// PlatformInterface carries the address that Kubernetes uses on the firewall
// itself. It is not connected to anything.
const PlatformInterface = "ngfw-node"

// ContainerName reports whether s can be the name of a container.
func ContainerName(s string) bool { return containerRE.MatchString(s) }

// Containers lists the containers of c.
func Containers(c Config) []api.Container {
	if c.Containers == nil {
		return nil
	}
	return *c.Containers
}

// WaitName is the container in a pod that waits for WaitFor.
const WaitName = "wait"

// Companions lists what runs together with x.
func Companions(x api.Container) []api.ContainerCompanion { return List(x.Companions) }

// ContainerNetwork finds the network that a container is in.
func ContainerNetwork(c Config, x api.Container) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(x.Address)
	if err != nil || !a.Is4() {
		return netip.Prefix{}, false
	}
	for _, i := range c.Interfaces {
		if i.Name == x.Interface {
			return DHCPNetwork(i, a)
		}
	}
	return netip.Prefix{}, false
}

func (v *checker) containers() {
	ifaces := map[string]api.Interface{}
	for _, i := range v.c.Interfaces {
		ifaces[i.Name] = i
		if i.Name == PlatformInterface || strings.HasPrefix(i.Name, "ctr-") {
			v.add(at("interfaces", i.Name), "%q is reserved", i.Name)
		}
	}
	list := Containers(v.c)
	keys(v, "containers", list, func(x api.Container) string { return x.Name }, containerRE,
		"Use up to 31 small letters, digits and dashes, starting with a letter")
	used := map[string]string{}
	for _, x := range list {
		p := func(f ...string) []string { return append(at("containers", x.Name), f...) }
		v.program(api.ContainerCompanion{Image: x.Image, User: x.User, Environment: x.Environment, Volumes: x.Volumes, MemoryMb: x.MemoryMb}, p)
		seen := map[string]bool{}
		for _, y := range Companions(x) {
			p := func(f ...string) []string { return append(at("containers", x.Name, "companions", y.Name), f...) }
			switch {
			case !containerRE.MatchString(y.Name):
				v.add(p("name"), "Use up to 31 small letters, digits and dashes, starting with a letter")
			case y.Name == x.Name || y.Name == WaitName:
				v.add(p("name"), "A companion cannot be called %s here. Use another name, such as db", y.Name)
			case seen[y.Name]:
				v.add(p("name"), "%q is used twice", y.Name)
			}
			seen[y.Name] = true
			v.program(y, p)
		}
		v.place(ifaces, used, x.Name, x.Interface, x.Address, false, p)
		if h, ok := HostPart(Str(x.HostPart)); ok {
			if h == netip.MustParseAddr("::1") {
				v.add(p("hostPart"), "The firewall has the address that ends with ::1")
			}
			if i, found := ifaces[x.Interface]; found && !HasIPv6Network(i) {
				v.add(p("hostPart"), "%s has no IPv6 network. Give it a part of the provider's prefix, or a fixed address with /64", x.Interface)
			}
			at := x.Interface + " " + h.String()
			if other, dup := used[at]; dup {
				v.add(p("hostPart"), "%s already has this address", other)
			}
			used[at] = x.Name
		} else {
			v.hostPart(x.HostPart, p("hostPart"))
		}
		if x.App != nil && (len(*x.App) > 63 || !appRE.MatchString(*x.App)) {
			v.add(p("app"), "%q is not the name of an app", *x.App)
		}
		if w := Str(x.WaitFor); w != "" {
			if a, err := netip.ParseAddrPort(w); err != nil || !a.Addr().Is4() || a.Port() == 0 {
				v.add(p("waitFor"), "%q is not an IPv4 address with a port, such as 192.168.50.11:5432", w)
			}
		}
	}
}

// place checks where a container or machine is in the network. used has the addresses
// of those before it. A machine can be at any port with a network, a container only at a
// bridge with a fixed address.
func (v *checker) place(ifaces map[string]api.Interface, used map[string]string, name, iface, address string, machine bool, p func(f ...string) []string) {
	i, ok := ifaces[iface]
	kind := "bridge"
	if machine {
		kind = "interface"
	}
	ref(v, ifaces, kind, iface, p("interface"))
	learns := machine && i.Mode == api.InterfaceModeDhcp
	switch {
	case !ok:
	case !machine && i.Type != api.InterfaceTypeBridge:
		v.add(p("interface"), "%s is not a bridge", iface)
	case machine && !HoldsMachines(i):
		v.add(p("interface"), "%s takes no more devices. Use a port, a VLAN, a bond or a bridge", iface)
	case machine && !learns && !FirstIPv4(i).IsValid():
		v.add(p("interface"), "%s has no IPv4 network. If it is part of a bridge, use the bridge", iface)
		ok = false
	}
	net, inNet := ContainerNetwork(v.c, api.Container{Interface: iface, Address: address})
	a, err := netip.ParseAddr(address)
	switch {
	case address == "auto":
		if learns {
			v.add(p("address"), "A router gives addresses to %s, so only you know which are free. Enter one that it does not give to others", iface)
		} else {
			v.add(p("address"), "Choose a %s with a fixed IPv4 address, so that the firewall can find a free address there", kind)
		}
	case err != nil || !a.Is4():
		v.add(p("address"), "%q is not an IPv4 address", address)
	case !ok || slices.Contains(List(i.Addresses), address+"/32"):
		if ok {
			v.add(p("address"), "%s is one more address of the firewall. Take it away from %s first", a, iface)
		}
	case learns && !inNet:
	case !inNet:
		v.add(p("address"), "%s is not in the network of %s", a, iface)
	case a == net.Addr():
		v.add(p("address"), "%s is the address of the firewall", a)
	case net.Bits() < 31 && (a == net.Masked().Addr() || !net.Contains(a.Next())):
		v.add(p("address"), "%s is the network or broadcast address of its network", a)
	}
	for _, d := range v.c.Dhcp {
		from, err1 := netip.ParseAddr(d.Start)
		to, err2 := netip.ParseAddr(d.End)
		if d.Interface == iface && err == nil && err1 == nil && err2 == nil && !a.Less(from) && !to.Less(a) {
			v.add(p("address"), "The DHCP server hands out %s. Choose an address outside %s to %s", a, from, to)
		}
	}
	if other, dup := used[address]; dup {
		v.add(p("address"), "%s is already used by %s", address, other)
	}
	used[address] = name
}

// program checks what a container and its companions have in common.
func (v *checker) program(x api.ContainerCompanion, p func(f ...string) []string) {
	if len(x.Image) > 255 || !imageRE.MatchString(x.Image) {
		v.add(p("image"), "%q is not the name of an image, such as docker.io/library/nginx:1.29", x.Image)
	}
	seen := map[string]bool{}
	for _, e := range List(x.Environment) {
		if !settingRE.MatchString(e.Name) || seen[e.Name] {
			v.add(p("environment", e.Name), "%q is not a valid name or is used twice", e.Name)
		}
		seen[e.Name] = true
	}
	for n, d := range List(x.Volumes) {
		first, _, _ := strings.Cut(strings.TrimPrefix(d, "/"), "/")
		if !path.IsAbs(d) || path.Clean(d) != d || d == "/" || strings.Contains(d, ":") || len(d) > 200 || slices.Contains([]string{"proc", "sys", "dev"}, first) {
			v.add(p("volumes"), "%q cannot be a volume. Use a full path, such as /data", d)
		}
		if slices.Contains(List(x.Volumes)[:n], d) {
			v.add(p("volumes"), "%q is listed twice", d)
		}
	}
	if x.User != nil && (*x.User < 0 || *x.User > 65535) {
		v.add(p("user"), "Use a number between 0 and 65535")
	}
	if x.MemoryMb != nil && (*x.MemoryMb < 16 || *x.MemoryMb > 1<<20) {
		v.add(p("memoryMb"), "Use at least 16 MB")
	}
}
