package catalog

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// System is a virtual machine with a ready system in it.
type System struct {
	// Version is that of the system when it is installed. It updates itself. This and the
	// images come from the version of the app, not from what says how to run it.
	Version string `json:"-"`
	// Images are disk images by processor. Those without a SHA-256 are the newest of
	// their version, so that a new machine does not begin with old bugs.
	Images   map[string]Image `json:"-"`
	Cpus     int
	MemoryMb int
	DiskGb   int
	Firmware api.VirtualMachineFirmware
	// Login is who signs in to the system: needed, optional, or none for one that has
	// no cloud-init.
	Login string
	Setup string // for its first start
}

// Image is a disk image that the user's firewall downloads from its makers.
type Image struct{ URL, SHA256 string }

// What the user can choose for each machine.
const (
	settingUser     = "USER"
	settingPassword = "PASSWORD"
	settingKey      = "SSH_KEY"
	settingCpus     = "CPUS"
	settingMemory   = "MEMORY_MB"
	settingDisk     = "DISK_GB"

	usualUser = "admin"
)

// settings are all things to ask the user for.
func (a App) settings() []Setting {
	s := a.System
	if s == nil {
		return a.Settings
	}
	out := slices.Clone(a.Settings)
	if s.Login != "none" {
		why := "It may use sudo"
		if s.Login == "optional" {
			why = "Optional, to sign in to the system under the app"
		}
		out = append(out, Setting{Name: settingUser, Title: "User", Help: why, Placeholder: usualUser},
			Setting{Name: settingPassword, Title: "Password of the user", Help: "For the screen and for SSH", Secret: true},
			Setting{Name: settingKey, Title: "SSH key of the user", Help: "A public key. Give a password, a key or both", Placeholder: "ssh-ed25519 AAAA… me"})
	}
	return append(out, Setting{Name: settingCpus, Title: "Processors", Placeholder: strconv.Itoa(s.Cpus)},
		Setting{Name: settingMemory, Title: "Memory (MB)", Help: "Taken from the firewall while it runs", Placeholder: strconv.Itoa(s.MemoryMb)},
		Setting{Name: settingDisk, Title: "Disk (GB)", Help: "It takes only what is written to it, and can become larger later", Placeholder: strconv.Itoa(s.DiskGb)})
}

func (m Machine) systemProblem(a App) string {
	if m.NoMachines != "" {
		return m.NoMachines
	}
	if a.System.Images[m.Arch].URL == "" {
		return "Its makers have no disk image for the processor of this firewall"
	}
	if a.Processor == "x86-64-v3" && m.Arch == "amd64" && !slices.Contains(m.Features, "avx2") {
		return "It needs a newer processor, with AVX2"
	}
	return ""
}

// machine is the virtual machine of the app, without its address.
func (a App) machine(arch, name, iface string, values map[string]string) (api.VirtualMachine, error) {
	s, i := a.System, a.System.Images[arch]
	x := api.VirtualMachine{Name: name, Description: &a.Title, App: &a.Name, Interface: iface, Image: &i.URL}
	if i.SHA256 != "" {
		x.ImageSha256 = &i.SHA256
	}
	if s.Firmware != "" {
		x.Firmware = &s.Firmware
	}
	if s.Setup != "" {
		x.Setup = &s.Setup
	}
	for _, n := range []struct {
		setting string
		usual   int
		to      **int
	}{{settingCpus, s.Cpus, &x.Cpus}, {settingMemory, s.MemoryMb, &x.MemoryMb}, {settingDisk, s.DiskGb, &x.DiskGb}} {
		v := n.usual
		if g := values[n.setting]; g != "" {
			var err error
			if v, err = strconv.Atoi(g); err != nil || v < 1 {
				return x, fmt.Errorf("%s must be a number, and %q is none", n.setting, g)
			}
		}
		*n.to = &v
	}
	password, key := values[settingPassword], values[settingKey]
	if password == "" && key == "" {
		if s.Login == "needed" {
			return x, fmt.Errorf("give %s a %s or an %s. Without one nobody can sign in", a.Title, settingPassword, settingKey)
		}
		return x, nil
	}
	user := values[settingUser]
	if user == "" {
		user = usualUser
	}
	x.Login = &user
	if password != "" {
		x.Password = &password
	}
	if key != "" {
		var keys []string
		for l := range strings.Lines(key) {
			if l = strings.TrimSpace(l); l != "" {
				keys = append(keys, l)
			}
		}
		x.SshKeys = &keys
	}
	return x, nil
}

// DescribeMachine adds to the state of a virtual machine where to open the app in it.
func DescribeMachine(s *api.VirtualMachineStatus, x api.VirtualMachine, c model.Config, live func(iface string) netip.Addr) {
	if a, ok := Find(model.Str(x.App)); ok && a.System != nil && a.Web != "" {
		s.Web = a.opensAt(c, x.Name, map[string]string{"address": x.Address}, live)
	}
}
