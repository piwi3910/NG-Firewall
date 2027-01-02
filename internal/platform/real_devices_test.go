package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/hardware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// TestRealDevices gives USB devices to a container and a virtual machine of the real
// Kubernetes and KubeVirt. It needs what TestRealMachine needs, and the modules vhci_hcd
// and cdc_acm of Linux.
func TestRealDevices(t *testing.T) {
	image := os.Getenv("MACHINE_IMAGE")
	if image == "" {
		t.Skip("MACHINE_IMAGE is not set")
	}
	run(t, "modprobe", "vhci_hcd")
	run(t, "modprobe", "cdc_acm")
	key := t.TempDir() + "/key"
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	// It says every second what it finds, and whether the stick answers.
	script := `while :; do
		{ echo "pod $HOSTNAME"
		ls /dev/ttyACM* /dev/stick /dev/serial/by-id /dev/bus/usb/* 2>/dev/null
		for d in /dev/stick /dev/ttyACM0 /dev/ttyACM1; do
			[ -c $d ] && stty -F $d raw -echo && exec 3<>$d && echo ping >&3 && read -t 2 x <&3 && echo "$d says $x"
			exec 3>&-
		done
		mknod /tmp/other c 166 1 && echo "it makes device files"
		[ -n "$(timeout 1 head -c 10 /dev/kmsg 2>/dev/null)" ] && echo "it reads the log of Linux"
		echo end; } >/data/new 2>&1
		mv /data/new /data/now; sleep 1
	done`
	box := api.Container{Name: "home", Image: "docker.io/library/alpine:3.22", Interface: "vms", Address: "192.168.50.20", Volumes: &[]string{"/data"},
		Command: &[]string{"sh", "-c", script}, HostDevices: &[]api.ContainerDevice{{Device: "zigbee", Path: model.Ptr("/dev/stick")}}}
	x := api.VirtualMachine{Name: "debian", Interface: "vms", Address: "192.168.50.10", Uuid: model.Ptr("6f1e1a52-8d4b-4c0e-9a55-0d6b5f2b8a11"),
		MemoryMb: model.Ptr(1024), Cpus: model.Ptr(1), DiskGb: model.Ptr(8), Image: &image, Login: model.Ptr("me"), SshKeys: &[]string{strings.TrimSpace(string(public))}, HostDevices: &[]string{"key"}}
	c := model.Config{Interfaces: labPorts(), Containers: &[]api.Container{box}, VirtualMachines: &[]api.VirtualMachine{x},
		HostDevices: &[]api.HostDevice{{Name: "zigbee", Device: "usb:16c0:05e1:one"}, {Name: "key", Device: "usb:16c0:05e1:two"}}}
	l := newLab(t, key)
	l.m.Devices(hardware.New(true).HostDevices)
	one := plugIn(t, "one", 0)
	two := plugIn(t, "two", 1)
	l.use(c)
	l.start()
	said := ""
	says := func(want string, not ...string) func() bool {
		return func() bool {
			b, _ := os.ReadFile(filepath.Join(render.VolumesDir, "home/data/now"))
			said = string(b)
			for _, n := range not {
				if strings.Contains(said, n) {
					return false
				}
			}
			return strings.Contains(said, want) && strings.HasSuffix(said, "end\n")
		}
	}
	defer func() { t.Logf("the container says\n%s", said) }()
	l.wait("the container talks to its stick", 5*time.Minute, says("/dev/stick says ping"))
	t.Log(said)
	if strings.Contains(said, "_two") || strings.Contains(said, "ttyACM1") || strings.Contains(said, "it makes") || strings.Contains(said, "it reads") || !strings.Contains(said, "_one") {
		t.Errorf("it has more or less than its stick:\n%s", said)
	}
	// Its state is from a look at Kubernetes that can be older than what it wrote.
	l.wait("nothing is missing any more", time.Minute, func() bool { return l.m.Containers()[0].Message == nil })

	// Out, and into another port.
	one.pullOut(t)
	l.wait("somebody hears that it is gone", time.Minute, func() bool { return model.Str(l.m.Containers()[0].Message) == "The device zigbee is not connected" })
	one = plugIn(t, "one", 4)
	l.wait("it talks to the stick at the other port", 3*time.Minute, func() bool { return l.m.Containers()[0].Message == nil && says("/dev/stick says ping")() })
	// Kubernetes starts again and forgets what was on offer.
	run(t, "systemctl", "restart", "kvguard-platform")
	box.Environment = &[]api.ContainerSetting{{Name: "NEW", Value: "1"}}
	c.Containers = &[]api.Container{box}
	if err := os.Remove(filepath.Join(render.VolumesDir, "home/data/now")); err != nil {
		t.Fatal(err)
	}
	l.use(c)
	l.wait("it talks to it after Kubernetes started again", 5*time.Minute, says("/dev/stick says ping"))

	l.wait("the machine runs", 12*time.Minute, func() bool { return l.m.Machines()[0].State == api.ModuleStateRunning })
	inside := func(command, want string) func() bool {
		return func() bool {
			s, err := l.inside("192.168.50.10", command)
			return err == nil && strings.Contains(s, want)
		}
	}
	l.wait("the machine has its stick", 5*time.Minute, inside("cat /sys/bus/usb/devices/*/serial", "two"))
	two.pullOut(t)
	l.wait("somebody hears that it is gone", time.Minute, func() bool { return model.Str(l.m.Machines()[0].Message) == "The device key is not connected" })
	two = plugIn(t, "two", 5)
	l.wait("it asks for a restart", time.Minute, func() bool { return strings.Contains(model.Str(l.m.Machines()[0].Message), "Restart") })
	if err := l.m.RestartMachine(t.Context(), "debian", false); err != nil {
		t.Fatal(err)
	}
	l.wait("the machine has its stick again", 8*time.Minute, func() bool {
		return l.m.Machines()[0].Message == nil && inside("cat /sys/bus/usb/devices/*/serial", "two")()
	})
	one.pullOut(t)
	two.pullOut(t)
}
