package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// A virtual function is a part of a network card that looks like a card of its own. Its
// interface moves into the container, and Linux on the firewall does not see its packets.
// The card itself keeps the container to its hardware address and VLAN.

// sys is a directory of the kernel, and another one in tests.
var sys = "/sys"

func sysfs(name string) string {
	b, _ := os.ReadFile(filepath.Join(sys, name))
	return strings.TrimSpace(string(b))
}

// again tries f until it works. Cards and their drivers need a moment after each change.
func again(f func() error) error {
	var err error
	for range 40 {
		if err = f(); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

// interfaceOf returns the interface of a virtual function here. There is none without a
// driver, or while it is in a container.
func interfaceOf(function string) string {
	if l, _ := filepath.Glob(filepath.Join(function, "net", "*")); len(l) > 0 {
		return filepath.Base(l[0])
	}
	return ""
}

// free finds a virtual function of f.Port that no container has: its number, and its
// directory.
func free(f render.Function) (int, string, error) {
	device := "class/net/" + f.Port + "/device"
	// The port gets its functions from the control service, and its containers start again
	// with another number. Until then those here go away at any moment.
	if n := sysfs(device + "/sriov_numvfs"); n != strconv.Itoa(f.Of) {
		return 0, "", fmt.Errorf("%s does not have its %d virtual functions yet", f.Port, f.Of)
	}
	for n := range f.Of {
		at, err := filepath.EvalSymlinks(filepath.Join(sys, device, "virtfn"+strconv.Itoa(n)))
		if err != nil {
			return 0, "", err
		}
		if interfaceOf(at) != "" {
			return n, at, nil
		}
	}
	return 0, "", fmt.Errorf("no virtual function of %s is free", f.Port)
}

func plugFunctions(ns, inside string, all []render.Function) error {
	if len(all) == 0 {
		return nil
	}
	lock, err := os.OpenFile("/run/kvguard-functions.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	for _, f := range all {
		if err := plugFunction(ns, inside, f); err != nil {
			return fmt.Errorf("virtual function %s: %w", f.Name, err)
		}
	}
	return nil
}

func plugFunction(ns, inside string, f render.Function) error {
	n, at, err := free(f)
	if err != nil {
		return err
	}
	of := []string{"link", "set", "dev", f.Port, "vf", strconv.Itoa(n)}
	set := func(args ...string) func() error {
		return func() error { return ip(append(of[:len(of):len(of)], args...)...) }
	}
	// With another hardware address, or in another VLAN, its packets are dropped.
	for _, s := range [][]string{{"mac", f.MAC}, {"vlan", strconv.Itoa(f.VLAN)}, {"spoofchk", "on"}} {
		if err := again(set(s...)); err != nil {
			return err
		}
	}
	_ = set("trust", "off")() // the default, and not every card knows it
	// Some drivers read the address only when they start. That also forgets what the last
	// container set up.
	if err := os.WriteFile(filepath.Join(at, "driver/unbind"), []byte(filepath.Base(at)), 0); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(sys, "bus/pci/drivers_probe"), []byte(filepath.Base(at)), 0); err != nil {
		return err
	}
	err = again(func() error {
		// udev may give it another name meanwhile.
		name := interfaceOf(at)
		if name == "" {
			return errors.New("its driver did not start")
		}
		return ip("link", "set", name, "netns", ns, "name", f.Name)
	})
	if err != nil {
		return err
	}
	in := func(args ...string) error { return ip(append([]string{"-n", ns}, args...)...) }
	if p, err := net.InterfaceByName(f.Port); err == nil && p.MTU != 1500 {
		if err := in("link", "set", f.Name, "mtu", strconv.Itoa(p.MTU)); err != nil {
			return err
		}
	}
	// Only one adapter learns a router from announcements for IPv6.
	other := f.Name
	if f.Gateway != "" {
		other = inside
	}
	if out, err := exec.Command("/usr/sbin/ip", "netns", "exec", ns, "/usr/sbin/sysctl", "-qw", "net/ipv6/conf/"+other+"/accept_ra_defrtr=0").CombinedOutput(); err != nil {
		return fmt.Errorf("sysctl: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if f.Address != "" {
		if err := in("addr", "add", f.Address, "dev", f.Name); err != nil {
			return err
		}
	}
	if err := in("link", "set", f.Name, "up"); err != nil {
		return err
	}
	if f.Gateway != "" {
		return in("route", "replace", "default", "via", f.Gateway, "dev", f.Name)
	}
	return nil
}

// giveBack takes the virtual functions out of a container that ends. Linux does it too, but
// then they keep a name that another interface here could need.
func giveBack() {
	ns, err := namespace()
	if err != nil {
		return
	}
	out, err := exec.Command("/usr/sbin/ip", "-n", ns, "-j", "-d", "link", "show").Output()
	if err != nil {
		return // gone already
	}
	for name, as := range functionsIn(out) {
		_ = ip("-n", ns, "link", "set", name, "down")
		_ = ip("-n", ns, "link", "set", name, "netns", "1", "name", as)
	}
}

// functionsIn finds the network cards in what ip says about links, and names them after
// their place on the mainboard.
func functionsIn(links []byte) map[string]string {
	var all []struct {
		Name   string `json:"ifname"`
		Bus    string `json:"parentbus"`
		Parent string `json:"parentdev"`
	}
	out := map[string]string{}
	if json.Unmarshal(links, &all) != nil {
		return out
	}
	for _, l := range all {
		if l.Bus == "pci" {
			out[l.Name] = "vf" + strings.NewReplacer(":", "", ".", "").Replace(l.Parent)
		}
	}
	return out
}
