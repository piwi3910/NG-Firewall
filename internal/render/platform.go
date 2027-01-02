package render

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

const (
	// PlatformDir is where Kubernetes keeps its state. It can be deleted:
	// everything in it is made from the configuration again.
	PlatformDir = "/var/lib/kvguard-platform"
	// VolumesDir has the data of the user's containers.
	VolumesDir = "/var/lib/kvguard-volumes"
	// PlatformBin has Kubernetes and what it calls.
	PlatformBin = "/usr/lib/kvguard/platform"
	// PlatformFile is the configuration of Kubernetes.
	PlatformFile = GeneratedDir + "/k3s.yaml"
	// NetworksFile tells which bridge and address each container has.
	NetworksFile = GeneratedDir + "/container-networks.json"
	// KubeletFile is written when Kubernetes starts, by packaging/modules/platform/reserve.
	KubeletFile = "/run/kvguard-platform/kubelet.yaml"
	// PauseImage holds the network of a container. It comes with the package.
	PauseImage = "ngfw.local/pause:2"

	PlatformAddress = "198.18.0.1"
)

// Attachment is the place of a container in the network.
type Attachment struct {
	Bridge string `json:"bridge,omitempty"`
	// Port is in place of Bridge for a machine at any other interface.
	Port string `json:"port,omitempty"`
	// MAC is the hardware address of the container or machine.
	MAC string `json:"mac,omitempty"`
	// Apart keeps it away from the others at its bridge, unless a policy allows it.
	Apart bool `json:"apart,omitempty"`
	// Free lets a machine use other addresses than its own.
	Free bool `json:"free,omitempty"`
	// Address is without prefix length and Gateway is empty where a DHCP server tells the
	// firewall about the network.
	Address string `json:"address"`
	Gateway string `json:"gateway,omitempty"`
	// HostPart is the end of its IPv6 address, or empty.
	HostPart string `json:"hostPart,omitempty"`
	// Functions are the virtual functions of network cards that it has besides.
	Functions []Function `json:"functions,omitempty"`
}

// Function is a virtual function of the card of a port, as an adapter of a container.
type Function struct {
	Name    string `json:"name"`
	Port    string `json:"port"`
	Of      int    `json:"of"` // how many the port has
	MAC     string `json:"mac"`
	VLAN    int    `json:"vlan,omitempty"`
	Address string `json:"address,omitempty"`
	Gateway string `json:"gateway,omitempty"`
}

// functions are the virtual functions of x.
func functions(c model.Config, x api.Container) []Function {
	var out []Function
	for _, f := range model.List(x.VirtualFunctions) {
		i, _ := model.FindInterface(c, f.Interface)
		// The same hardware address each time, so other devices find it at once.
		h := sha256.Sum256([]byte(PodName(x.Name) + "/" + f.Name))
		y := Function{Name: f.Name, Port: f.Interface, MAC: fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3], h[4]), Address: model.Str(f.Address), Gateway: model.Str(f.Gateway)}
		if i.VirtualFunctions != nil {
			y.Of = *i.VirtualFunctions
		}
		if f.Vlan != nil {
			y.VLAN = *f.Vlan
		}
		out = append(out, y)
	}
	return out
}

// PodName is the name that Kubernetes gives the only copy of a container.
func PodName(container string) string { return container + "-0" }

// The pod of a virtual machine has this name, with something random after it.
const machinePod = "virt-launcher-"

// PlaceName is the name under which Attachments has the place of a pod.
func PlaceName(pod string) string {
	if rest, ok := strings.CutPrefix(pod, machinePod); ok {
		if n := strings.LastIndex(rest, "-"); n > 0 {
			return machinePod + rest[:n]
		}
	}
	return pod
}

// NeedsPlatform reports whether c has anything that runs on Kubernetes.
func NeedsPlatform(c model.Config) bool {
	if _, ai := model.AiGateway(c); ai || len(model.IpsModes(c)) > 0 || model.DnsFiltering(c) || model.Scans(c) {
		return true
	}
	return model.BacksUpWorkloads(c) || model.RunsMachines(c) || slices.ContainsFunc(model.Containers(c), func(x api.Container) bool { return !model.Bool(x.Disabled) })
}

// Attachments returns the place of each container and virtual machine by PlaceName.
func Attachments(c model.Config) map[string]Attachment {
	out := map[string]Attachment{}
	for _, x := range model.Containers(c) {
		if n, ok := model.ContainerNetwork(c, x); ok {
			a, _ := netip.ParseAddr(x.Address)
			i, _ := model.FindInterface(c, x.Interface)
			out[PodName(x.Name)] = Attachment{Bridge: x.Interface, MAC: ContainerMAC(PodName(x.Name)), Apart: model.KeepsApart(i), Address: netip.PrefixFrom(a, n.Bits()).String(), Gateway: n.Addr().String(), HostPart: model.Str(x.HostPart), Functions: functions(c, x)}
		}
	}
	for _, x := range model.Machines(c) {
		i, ok := model.FindInterface(c, x.Interface)
		a, err := netip.ParseAddr(x.Address)
		if !ok || err != nil {
			continue
		}
		p := Attachment{Address: x.Address, MAC: model.MachineAddress(x), Free: model.Bool(x.OtherAddresses)}
		if n, ok := model.MachineNetwork(c, x); ok {
			p.Address, p.Gateway = netip.PrefixFrom(a, n.Bits()).String(), n.Addr().String()
		} else if i.Mode != api.InterfaceModeDhcp {
			continue
		}
		if i.Type == api.InterfaceTypeBridge {
			p.Bridge, p.Apart = x.Interface, model.KeepsApart(i)
		} else {
			p.Port = x.Interface
		}
		out[machinePod+x.Name] = p
	}
	return out
}

// ContainerNetworks is the content of NetworksFile.
func ContainerNetworks(c model.Config) string {
	b, _ := json.MarshalIndent(Attachments(c), "", "  ")
	return string(b) + "\n"
}

// platform runs Kubernetes while something needs it. It only starts and
// watches containers: it gets no say in addresses, routes or firewall rules.
func platform(r *Rendered, c model.Config, _ objects.Contents) {
	if !NeedsPlatform(c) {
		return
	}
	r.Files[NetworksFile] = File{Content: ContainerNetworks(c), Mode: 0o644}
	r.Files[PlatformFile] = File{Content: header + k3sConfig(c), Mode: 0o600}
	base := NetworkDir + "/" + FilePrefix + model.PlatformInterface
	r.Files[base+".netdev"] = File{Content: header + "[NetDev]\nName=" + model.PlatformInterface + "\nKind=dummy\n", Mode: 0o644}
	r.Files[base+".network"] = File{Content: header + "[Match]\nName=" + model.PlatformInterface + "\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nAddress=" + PlatformAddress + "/32\n", Mode: 0o644}
	// The second unit removes the containers when it stops, so the order
	// matters: Kubernetes would start them again.
	r.Units = append(r.Units, Unit{Name: "kvguard-platform.service", Files: []string{PlatformFile}, Optional: true}, Unit{Name: "kvguard-containers.service", Optional: true})
}

// volumeControllers are for volumes as objects of Kubernetes. Only Velero uses those.
const volumeControllers = "persistentvolume-binder-controller,persistentvolumeclaim-protection-controller,persistentvolume-protection-controller,"

func k3sConfig(c model.Config) string {
	if !model.BacksUpWorkloads(c) {
		return k3s
	}
	return strings.Replace(k3s, "controllers=", "controllers="+volumeControllers, 1)
}

// The addresses are only used on the firewall itself. Nothing is reachable from
// the network, also because the rules do not allow it.
const k3s = `data-dir: ` + PlatformDir + `
write-kubeconfig: ` + PlatformDir + `/admin.yaml
write-kubeconfig-mode: "0600"
bind-address: ` + PlatformAddress + `
node-ip: ` + PlatformAddress + `
node-name: ngfw
cluster-cidr: 198.18.2.0/24
service-cidr: 198.18.1.0/24
pause-image: ` + PauseImage + `
# Containers get their network from the firewall, not from Kubernetes.
flannel-backend: none
egress-selector-mode: disabled
disable-network-policy: true
disable-kube-proxy: true
# K3s sets the connection limit and time limits of the whole firewall from these,
# also without the proxy. With 0 it leaves the values of the firewall alone.
kube-proxy-arg:
  - conntrack-max-per-core=0
  - conntrack-min=0
  - conntrack-tcp-timeout-established=0s
  - conntrack-tcp-timeout-close-wait=0s
disable-cloud-controller: true
disable-helm-controller: true
disable: [coredns, servicelb, traefik, local-storage, metrics-server, runtimes]
kubelet-arg:
  - config=` + KubeletFile + `
  - housekeeping-interval=30s
# One small node: leave out what only a cluster needs, to use less memory and
# processor time when idle.
kube-apiserver-arg:
  - enable-priority-and-fairness=false
  - profiling=false
  - default-watch-cache-size=10
  # Without the proxy, it has to find the programs behind a service itself. Only
  # those of KubeVirt have one, and run in the network of the firewall.
  - enable-aggregator-routing=true
kube-scheduler-arg:
  - leader-elect=false
  - profiling=false
kube-controller-manager-arg:
  - leader-elect=false
  - profiling=false
  - controllers=statefulset-controller,deployment-controller,replicaset-controller,daemonset-controller,job-controller,endpointslice-controller,namespace-controller,serviceaccount-controller,garbage-collector-controller,pod-garbage-collector-controller,node-lifecycle-controller,taint-eviction-controller,root-ca-certificate-publisher-controller,clusterrole-aggregation-controller
  - node-monitor-period=1m
  - node-monitor-grace-period=10m
`

// Platform renders only what Kubernetes needs, for tests with the real one.
func Platform(c model.Config) Rendered {
	r := Rendered{Files: map[string]File{}}
	platform(&r, c, nil)
	return r
}

// In completes a with what a DHCP server told about its network.
func (a Attachment) In(network netip.Prefix, router string) (Attachment, error) {
	ip, err := netip.ParseAddr(a.Address)
	if err != nil {
		return a, err
	}
	if !network.Contains(ip) {
		return a, fmt.Errorf("%s is not in %s, the network of %s", ip, network.Masked(), a.Bridge+a.Port)
	}
	if a.Gateway = router; router == "" {
		return a, fmt.Errorf("the DHCP server at %s names no router", a.Bridge+a.Port)
	}
	a.Address = netip.PrefixFrom(ip, network.Bits()).String()
	return a, nil
}
