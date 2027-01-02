package platform

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/catalog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// TestRealMachine runs a virtual machine with the real Kubernetes, KubeVirt and Debian. It
// needs root, test/machines/prepare.sh and some minutes, so it only runs when asked.
func TestRealMachine(t *testing.T) {
	image := os.Getenv("MACHINE_IMAGE")
	if image == "" {
		t.Skip("MACHINE_IMAGE is not set")
	}
	key := t.TempDir() + "/key"
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	x := api.VirtualMachine{Name: "debian", Interface: "vms", Address: "192.168.50.10", Uuid: model.Ptr("6f1e1a52-8d4b-4c0e-9a55-0d6b5f2b8a11"),
		MemoryMb: model.Ptr(1024), Cpus: model.Ptr(1), DiskGb: model.Ptr(8), Image: &image, Disks: &[]api.VirtualDisk{{Name: "data", SizeGb: 2}},
		Login: model.Ptr("me"), Password: model.Ptr(`a "b" $c`), SshKeys: &[]string{strings.TrimSpace(string(public))}, Setup: model.Ptr("#!/bin/sh\necho done >/var/lib/first-start\n")}
	c := func(l ...api.VirtualMachine) model.Config {
		return model.Config{Interfaces: labPorts(), VirtualMachines: &l}
	}
	l := newLab(t, key)
	m, ctx, use, wait := l.m, t.Context(), l.use, l.wait
	use(c(x))
	l.start()
	state := func(s api.ModuleState) func() bool {
		return func() bool { l := m.Machines(); return len(l) > 0 && l[0].State == s }
	}
	inside := func(command string) (string, error) { return l.inside("192.168.50.10", command) }
	answers := func(command, want string) func() bool {
		return func() bool { s, err := inside(command); return err == nil && strings.Contains(s, want) }
	}
	wait("it runs", 9*time.Minute, state(api.ModuleStateRunning))
	wait("it lets me in", 5*time.Minute, answers("hostname", "debian"))
	wait("the first start is over", 3*time.Minute, answers("cat /var/lib/first-start", "done"))
	all, _ := inside("ip -br address; ip route; cat /etc/resolv.conf; lsblk -b; df -h /; sudo id -u; ls /dev/disk/by-id")
	t.Log(all)
	for _, want := range []string{"192.168.50.10/24", "default via 192.168.50.1", fmt.Sprint(2 << 30), fmt.Sprint(8 << 30), "virtio-data"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %s in there", want)
		}
	}
	if mac, _ := inside("cat /sys/class/net/e*/address"); mac != model.MachineAddress(x) {
		t.Errorf("the hardware address is %s, not %s", mac, model.MachineAddress(x))
	}

	conn, err := m.Screen(ctx, "debian")
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := conn.Read(ctx)
	if err != nil || !strings.HasPrefix(string(b), "RFB ") {
		t.Errorf("the screen says %q, %v", b, err)
	}
	_ = conn.CloseNow()
	wait("its use is known", 3*time.Minute, func() bool {
		for _, s := range m.LookMachines() {
			return s.MemoryBytes != nil && *s.CpuPercent > 0 && s.DiskBytes != nil
		}
		return false
	})
	for _, s := range m.Modules() {
		if s.MemoryBytes != nil {
			t.Logf("%s: %d MB, %.1f %%", s.Name, *s.MemoryBytes>>20, *s.CpuPercent)
		}
	}
	for _, s := range m.LookMachines() {
		if s.MemoryBytes == nil || s.DiskBytes == nil || *s.DiskBytes < 100<<20 {
			t.Error("it does not say what the machine uses")
		} else {
			t.Logf("the machine: %d MB, %.1f %%, %d MB on the drive", *s.MemoryBytes>>20, *s.CpuPercent, *s.DiskBytes>>20)
		}
	}

	boot, _ := inside("cat /proc/sys/kernel/random/boot_id; echo kept | sudo tee /root/kept; sync")
	if err := m.RestartMachine(ctx, "debian", false); err != nil {
		t.Fatal(err)
	}
	another := func() bool {
		s, err := inside("cat /proc/sys/kernel/random/boot_id; sudo cat /root/kept")
		return err == nil && strings.Contains(s, "kept") && !strings.Contains(boot, strings.Fields(s)[0])
	}
	wait("it is back after a restart", 5*time.Minute, another)
	clean := func() {
		t.Helper()
		// The last messages of the time before.
		if s, _ := inside("sudo journalctl -b -1 -n 30 --no-pager"); !strings.Contains(s, "Journal stopped") && !strings.Contains(s, "power off") && !strings.Contains(s, "Shutting down") {
			t.Errorf("it did not shut down well:\n%s", s)
		}
	}
	clean()

	// More memory and a larger disk take a restart.
	x.MemoryMb, x.DiskGb = model.Ptr(1280), model.Ptr(9)
	use(c(x))
	wait("it has a larger disk", 5*time.Minute, answers("lsblk -b", fmt.Sprint(9<<30)))

	// As when the firewall restarts.
	boot, _ = inside("cat /proc/sys/kernel/random/boot_id")
	from := time.Now()
	run(t, "systemctl", "stop", "kvguard-platform")
	run(t, "systemctl", "stop", "kvguard-containers")
	took := time.Since(from)
	t.Logf("everything stops in %.0f s", took.Seconds())
	if took > 80*time.Second {
		t.Error("that is too long")
		out, _ := exec.Command("journalctl", "-u", "kvguard-containers", "-u", "kubepods.slice", "-n", "40", "--no-pager").CombinedOutput()
		t.Log(string(out))
	}
	run(t, "systemctl", "start", "kvguard-platform", "kvguard-containers")
	wait("it is back after everything stopped", 8*time.Minute, another)
	clean()

	// Another name, and the same machine.
	old := x
	x.Name = "server"
	if err := m.Renamed(model.Renames(c(old), c(x))); err != nil {
		t.Fatal(err)
	}
	use(c(x))
	wait("it has another name", 8*time.Minute, func() bool { return m.Machines()[0].Name == "server" && state(api.ModuleStateRunning)() && another() })

	// To the network of a port that is no bridge, with its whole address and the same disk.
	boot, _ = inside("cat /proc/sys/kernel/random/boot_id")
	x.Interface, x.Address = "lan0", "192.168.60.10"
	use(c(x))
	inside = func(command string) (string, error) { return l.inside("192.168.60.10", command) }
	wait("it is at another port", 8*time.Minute, another)
	if s, _ := inside("ip -br address; ip route; ping -c 2 192.168.60.20; getent hosts deb.debian.org && echo it finds names"); !strings.Contains(s, "192.168.60.10/24") || !strings.Contains(s, "default via 192.168.60.1") || !strings.Contains(s, " 2 received") || !strings.Contains(s, "it finds names") {
		t.Errorf("there it has:\n%s", s)
	}
	if b, err := exec.Command("ip", "netns", "exec", "device", "ping", "-c", "2", "192.168.60.10").CombinedOutput(); err != nil {
		t.Errorf("a device on the cable does not reach it: %s", b)
	}

	// With the last machine everything goes. The platform stays, as with another module.
	last := model.Config{Interfaces: c().Interfaces, Containers: &[]api.Container{{Name: "pause", Image: "ngfw.local/pause:2", Interface: "vms", Address: "192.168.50.11"}}}
	use(last)
	wait("KubeVirt is gone", 5*time.Minute, func() bool {
		out, err := exec.Command(render.PlatformBin+"/kubectl", "--kubeconfig", render.PlatformDir+"/admin.yaml", "get", "pods", "-A", "--no-headers").Output()
		return err == nil && !strings.Contains(string(out), "virt-")
	})

	// Nothing was confirmed so far, so everything is still there to go back.
	stored := func() string {
		t.Helper()
		b, err := ctr(ctx, "ls", "-q")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if !HasData("server") || !strings.Contains(stored(), "virt-launcher") {
		t.Error("its disks or images went before the confirmation")
	}
	said := make(chan string, 10)
	m.Log = func(kind, _, text string) { said <- kind + ": " + text }
	m.Kept(last)
	m.Erase([]engine.Gone{{Name: "server"}})
	wait("its disks are gone", time.Minute, func() bool { return !HasData("server") })
	wait("the images of KubeVirt are gone", 3*time.Minute, func() bool { return !strings.Contains(stored(), "virt-") })
	for range 2 {
		select {
		case text := <-said:
			t.Log(text)
			if !strings.Contains(text, "freed") {
				t.Error("it does not say how much that freed")
			}
		case <-time.After(time.Minute):
			t.Fatal("the log does not say it")
		}
	}
	if l := stored(); !strings.Contains(l, "pause") {
		t.Errorf("an image that is still used went too:\n%s", l)
	}
}

// TestRealSystems installs systems of the catalogue, one after the other, and looks
// whether they let their user in.
func TestRealSystems(t *testing.T) {
	apps := os.Getenv("SYSTEMS")
	if apps == "" {
		t.Skip("SYSTEMS is not set")
	}
	key := t.TempDir() + "/key"
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	l := newLab(t, key)
	base := model.Config{Interfaces: labPorts()}
	for i, name := range strings.Split(apps, ",") {
		t.Run(name, func(t *testing.T) {
			l.t = t
			a, ok := catalog.Find(name)
			if !ok {
				t.Fatal("it is not in the catalogue")
			}
			c := model.Clone(base)
			settings := []api.ContainerSetting{}
			if a.System.DiskGb > 32 { // the test machine has no more room
				settings = append(settings, api.ContainerSetting{Name: "DISK_GB", Value: "24"})
			}
			if a.System.Login != "none" {
				settings = append(settings, api.ContainerSetting{Name: "USER", Value: "me"}, api.ContainerSetting{Name: "SSH_KEY", Value: string(public)})
			}
			out, err := catalog.Install(&c, a, api.InstallRequest{Interface: model.Ptr("lan0"), AcceptTerms: model.Ptr(true), Settings: &settings}, catalog.Surroundings{
				Machine: catalog.ThisMachine(), Seen: func(netip.Addr) bool { return false }, HasData: func(string) bool { return false }})
			if err != nil {
				t.Fatal(err)
			}
			l.use(c)
			if i == 0 {
				l.start()
			}
			l.wait("it runs", 9*time.Minute, func() bool {
				s := l.m.Machines()
				return len(s) == 1 && s[0].Name == name && s[0].State == api.ModuleStateRunning
			})
			if a.System.Login != "none" {
				l.wait("it lets me in", 6*time.Minute, func() bool { _, err := l.inside(out.Address, "sudo true"); return err == nil })
				s, _ := l.inside(out.Address, "cat /etc/os-release | head -3; sudo cloud-init status --wait; df -h / | tail -1; free -m | head -2")
				t.Log(s)
				if strings.Contains(s, "status: error") {
					t.Error("the first start went wrong")
				}
			}
			if out.Web == "" {
				return
			}
			defer func() {
				s, _ := l.inside(out.Address, "sudo journalctl -u install-unifi-os --no-pager | tail -60; sudo systemctl status uosserver --no-pager; df -h / /tmp; free -m; sudo ss -ltnup | head -40")
				t.Log(s)
			}()
			web := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // its own certificate
			said, next := "", time.Now()
			l.wait("its web page opens at "+out.Web, 20*time.Minute, func() bool {
				r, err := web.Get(out.Web)
				if err != nil {
					if time.Now().After(next) {
						next = time.Now().Add(20 * time.Second)
						if s, err := l.inside(out.Address, "sudo journalctl -u install-unifi-os --no-pager -o cat | tail -4"); err == nil && s != said {
							t.Logf("%4.0f s  %s", time.Since(l.began).Seconds(), s)
							said = s
						}
					}
					return false
				}
				_ = r.Body.Close()
				return r.StatusCode < 400
			})
			// A device on the same cable opens it too, and the port that the program has itself.
			for _, u := range []string{out.Web, out.Web + ":11443"} {
				if name != "unifi-os" {
					break
				}
				if b, err := exec.Command("ip", "netns", "exec", "device", "curl", "-ksSfL", "-m", "20", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}", u).CombinedOutput(); err != nil {
					t.Errorf("a device does not open %s: %v %s", u, err, b)
				} else {
					t.Logf("a device opens %s: %s", u, b)
				}
			}
		})
		_ = os.RemoveAll(render.VolumesDir + "/" + name)
	}
}

// labPorts are the interfaces that test/machines/prepare.sh makes.
func labPorts() []api.Interface {
	return []api.Interface{{Name: "vms", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.50.1/24"}},
		{Name: "lan0", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.60.1/24"}}}
}

// lab is Kubernetes on this computer, with what runs on it.
type lab struct {
	t     *testing.T
	m     *Manager
	key   string
	began time.Time
}

func newLab(t *testing.T, key string) *lab {
	l := &lab{t: t, m: New(true), key: key, began: time.Now()}
	_, err := os.Stat("/dev/kvm")
	l.m.virtual.emulate = err != nil
	t.Log("emulated:", l.m.virtual.emulate)
	return l
}

func (l *lab) start() {
	run(l.t, "systemctl", "start", "kvguard-platform", "kvguard-containers")
	go l.m.Run(context.WithoutCancel(l.t.Context()))
}

// use makes c the running configuration.
func (l *lab) use(c model.Config) {
	l.t.Helper()
	for p, f := range render.Platform(c).Files {
		if strings.HasPrefix(p, render.GeneratedDir) {
			if err := os.WriteFile(p, []byte(f.Content), 0o600); err != nil {
				l.t.Fatal(err)
			}
		}
	}
	l.m.Running(c)
}

func (l *lab) wait(what string, limit time.Duration, ok func() bool) {
	l.t.Helper()
	last, from := "", time.Now()
	for !ok() {
		now := ""
		for _, s := range l.m.Modules() {
			now += fmt.Sprintf("%s: %s %s; ", s.Name, s.State, model.Str(s.Message))
		}
		for _, s := range l.m.LookMachines() {
			now += fmt.Sprintf("%s: %s %s", s.Name, s.State, model.Str(s.Message))
		}
		if now != last {
			l.t.Logf("%4.0f s  %s", time.Since(l.began).Seconds(), now)
			last = now
		}
		if time.Since(from) > limit {
			for _, c := range []string{"ip -d -br link", "ip neigh", "bridge link", "find " + render.VolumesDir + " -name disk.img -ls"} {
				out, _ := exec.Command("sh", "-c", c).CombinedOutput()
				l.t.Logf("%s\n%s", c, out)
			}
			s, err := l.inside("192.168.50.10", "lsblk -b; uptime")
			l.t.Logf("inside: %v\n%s", err, s)
			l.t.Fatalf("%s does not happen", what)
		}
		time.Sleep(time.Second)
	}
	l.t.Logf("%4.0f s  %s", time.Since(l.began).Seconds(), what)
}

// inside runs a command in the machine at address.
func (l *lab) inside(address, command string) (string, error) {
	out, err := exec.Command("ssh", "-i", l.key, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=3", "-o", "BatchMode=yes", "me@"+address, command).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}
