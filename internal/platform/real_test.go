package platform

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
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
		return model.Config{Interfaces: []api.Interface{{Name: "vms", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.50.1/24"}}}, VirtualMachines: &l}
	}
	m := New(true)
	_, err = os.Stat("/dev/kvm")
	m.virtual.emulate = err != nil
	t.Log("emulated:", m.virtual.emulate)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	use := func(c model.Config) {
		t.Helper()
		r := render.Platform(c)
		for p, f := range r.Files {
			if strings.HasPrefix(p, render.GeneratedDir) {
				if err := os.WriteFile(p, []byte(f.Content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		m.Running(c)
	}
	use(c(x))
	run(t, "systemctl", "start", "ngfw-platform", "ngfw-containers")
	go m.Run(ctx)
	began := time.Now()
	wait := func(what string, limit time.Duration, ok func() bool) {
		t.Helper()
		last, from := "", time.Now()
		for !ok() {
			now := ""
			for _, s := range append(m.Modules()[:1:1], m.Modules()[len(m.Modules())-1]) {
				now += fmt.Sprintf("%s: %s %s; ", s.Name, s.State, model.Str(s.Message))
			}
			for _, s := range m.LookMachines() {
				now += fmt.Sprintf("%s: %s %s", s.Name, s.State, model.Str(s.Message))
			}
			if now != last {
				t.Logf("%4.0f s  %s", time.Since(began).Seconds(), now)
				last = now
			}
			if time.Since(from) > limit {
				t.Fatalf("%s does not happen", what)
			}
			time.Sleep(time.Second)
		}
		t.Logf("%4.0f s  %s", time.Since(began).Seconds(), what)
	}
	state := func(s api.ModuleState) func() bool {
		return func() bool { l := m.Machines(); return len(l) > 0 && l[0].State == s }
	}
	inside := func(command string) (string, error) {
		out, err := exec.Command("ssh", "-i", key, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=3", "-o", "BatchMode=yes", "me@192.168.50.10", command).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	answers := func(command, want string) func() bool {
		return func() bool { s, err := inside(command); return err == nil && strings.Contains(s, want) }
	}
	wait("it runs", 15*time.Minute, state(api.ModuleStateRunning))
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
	time.Sleep(40 * time.Second)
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
	run(t, "systemctl", "stop", "ngfw-platform")
	run(t, "systemctl", "stop", "ngfw-containers")
	t.Logf("everything stops in %.0f s", time.Since(from).Seconds())
	run(t, "systemctl", "start", "ngfw-platform", "ngfw-containers")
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

	// With the last machine everything goes. The platform stays, as with another module.
	use(model.Config{Interfaces: c().Interfaces, Containers: &[]api.Container{{Name: "pause", Image: "ngfw.local/pause:2", Interface: "vms", Address: "192.168.50.11"}}})
	wait("KubeVirt is gone", 5*time.Minute, func() bool {
		out, err := exec.Command(render.PlatformBin+"/kubectl", "--kubeconfig", render.PlatformDir+"/admin.yaml", "get", "pods", "-A", "--no-headers").Output()
		return err == nil && !strings.Contains(string(out), "virt-")
	})
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}
