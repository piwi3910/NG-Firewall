// Command ngfw-cni connects a container to the network of the firewall.
// Kubernetes calls it for each container. The bridge and address come from the
// configuration of the firewall, so a container is a device like any other: the
// zone of its bridge decides what it may do.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/platform"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const networksDir = "/run/netns"

func main() {
	version, err := run()
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"cniVersion": version, "code": 100, "msg": err.Error()})
		os.Exit(1)
	}
}

func ip(args ...string) error {
	out, err := exec.Command("/usr/sbin/ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// podName reads the name from the arguments that containerd passes.
func podName(args string) string {
	for a := range strings.SplitSeq(args, ";") {
		if v, ok := strings.CutPrefix(a, "K8S_POD_NAME="); ok {
			return v
		}
	}
	return ""
}

func run() (string, error) {
	var in struct {
		CNIVersion string `json:"cniVersion"`
	}
	b, err := io.ReadAll(os.Stdin)
	if err != nil {
		return "1.0.0", err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &in); err != nil {
			return "1.0.0", err
		}
	}
	if in.CNIVersion == "" {
		in.CNIVersion = "1.0.0"
	}
	if filepath.Base(os.Args[0]) == "loopback" {
		return in.CNIVersion, loopback(in.CNIVersion)
	}
	pod := podName(os.Getenv("CNI_ARGS"))
	// A virtual machine has a new pod each time it starts.
	pod = render.PlaceName(pod)
	link := platform.LinkName(pod)
	switch cmd := os.Getenv("CNI_COMMAND"); cmd {
	case "VERSION":
		return in.CNIVersion, json.NewEncoder(os.Stdout).Encode(map[string]any{"cniVersion": in.CNIVersion, "supportedVersions": []string{"0.4.0", "1.0.0", "1.1.0"}})
	case "ADD":
		return in.CNIVersion, add(in.CNIVersion, pod, link)
	case "DEL":
		giveBack()
		// It may be gone already, together with the container. And the next pod of a virtual
		// machine can start before the last one is cleaned up, so it may be that of the next.
		if of, err := os.ReadFile(filepath.Join("/sys/class/net", link, "ifalias")); err == nil && ours(string(of), os.Getenv("CNI_CONTAINERID")) {
			return in.CNIVersion, ip("link", "del", link)
		}
		return in.CNIVersion, nil
	case "CHECK", "STATUS", "GC":
		return in.CNIVersion, nil
	default:
		return in.CNIVersion, fmt.Errorf("unknown command %q", cmd)
	}
}

// ours reports whether a link with the note of is the one of container. Those from before
// this note have none.
func ours(of, container string) bool {
	of = strings.TrimSpace(of)
	return of == "" || of == container
}

// namespace returns the name of the network of the container.
func namespace() (string, error) {
	path := os.Getenv("CNI_NETNS")
	if filepath.Dir(strings.Replace(path, "/var/run/", "/run/", 1)) != networksDir {
		return "", fmt.Errorf("unexpected network namespace %q", path)
	}
	return filepath.Base(path), nil
}

// loopback is a plugin that containerd calls for every container before ours.
func loopback(version string) error {
	if os.Getenv("CNI_COMMAND") != "ADD" {
		return nil
	}
	ns, err := namespace()
	if err != nil {
		return err
	}
	if err := ip("-n", ns, "link", "set", "lo", "up"); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"cniVersion": version,
		"interfaces": []any{map[string]any{"name": "lo", "mac": "00:00:00:00:00:00", "sandbox": os.Getenv("CNI_NETNS")}},
		"ips":        []any{map[string]any{"address": "127.0.0.1/8", "interface": 0}},
	})
}

// at are those of all at port.
func at(all map[string]render.Attachment, port string) map[string]render.Attachment {
	out := map[string]render.Attachment{}
	for pod, a := range all {
		if a.Port == port {
			out[pod] = a
		}
	}
	return out
}

// fit gives both ends of a cable the packet size of the network that it goes to.
// Otherwise a bridge with jumbo frames would shrink to the size of its new member.
func fit(ns, inside, link, network string) error {
	n, err := net.InterfaceByName(network)
	if err != nil || n.MTU == 1500 || n.MTU < 1280 {
		return nil //nolint:nilerr // the next step says what is wrong with the network
	}
	size := strconv.Itoa(n.MTU)
	return errors.Join(ip("link", "set", link, "mtu", size), ip("-n", ns, "link", "set", inside, "mtu", size))
}

func add(version, pod, link string) error {
	all, err := platform.Places()
	if err != nil {
		return err
	}
	a, ok := all[pod]
	if !ok {
		return fmt.Errorf("%q is not a container in the configuration", pod)
	}
	if a.Gateway == "" {
		l, err := platform.Learned(a.Bridge + a.Port)
		if err != nil {
			return err
		}
		if a, err = a.In(l.Network, l.Router); err != nil {
			return err
		}
	}
	ns, err := namespace()
	if err != nil {
		return err
	}
	inside := os.Getenv("CNI_IFNAME")
	if _, err := os.Stat(filepath.Join("/sys/class/net", link)); err == nil {
		if err := ip("link", "del", link); err != nil {
			return err
		}
	}
	// The same hardware address each time, so other devices find it at once.
	h := sha256.Sum256([]byte(pod))
	mac := fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3], h[4])
	err = ip("link", "add", link, "type", "veth", "peer", "name", inside, "address", mac, "netns", ns)
	if err == nil && a.HostPart != "" {
		// The network comes from the announcements of the firewall.
		err = ip("-n", ns, "token", "set", a.HostPart, "dev", inside)
	}
	if err == nil {
		err = fit(ns, inside, link, a.Bridge+a.Port)
	}
	plug := []string{"link", "set", link, "up"}
	if a.Bridge != "" {
		plug = append(plug, "master", a.Bridge)
	}
	for _, args := range [][]string{
		{"link", "set", link, "alias", os.Getenv("CNI_CONTAINERID")},
		plug,
		{"-n", ns, "addr", "add", a.Address, "dev", inside},
		{"-n", ns, "link", "set", inside, "up"},
		{"-n", ns, "route", "add", "default", "via", a.Gateway},
	} {
		if err == nil {
			err = ip(args...)
		}
	}
	if err == nil && a.Port != "" {
		err = platform.Wire(context.Background(), at(all, a.Port), nil)
	}
	if err == nil {
		err = plugFunctions(ns, inside, a.Functions)
	}
	if err != nil {
		giveBack()
		return errors.Join(err, ip("link", "del", link))
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"cniVersion": version,
		"interfaces": []any{map[string]any{"name": inside, "mac": mac, "sandbox": os.Getenv("CNI_NETNS")}},
		"ips":        []any{map[string]any{"address": a.Address, "gateway": a.Gateway, "interface": 0}},
		"routes":     []any{map[string]any{"dst": "0.0.0.0/0", "gw": a.Gateway}},
	})
}
