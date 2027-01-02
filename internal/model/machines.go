package model

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var (
	diskRE     = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,14}[a-z0-9])?$`)
	sumRE      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	guestRE    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)
	guestKeyRE = regexp.MustCompile(`^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]+( [^\x00-\x1f\x7f]*)?$`)
)

// maxSetup keeps what a machine does at its first start below what Kubernetes
// takes in one object.
const maxSetup = 256 << 10

// The directories in the data of a machine that are not for one of its extra disks.
const (
	MainDisk      = "disk"
	InstallerDisk = "installer"
	setupDisk     = "setup"
)

// Machines lists the virtual machines of c.
func Machines(c Config) []api.VirtualMachine { return List(c.VirtualMachines) }

// RunsMachines reports whether a virtual machine of c is on.
func RunsMachines(c Config) bool {
	return slices.ContainsFunc(Machines(c), func(x api.VirtualMachine) bool { return !Bool(x.Disabled) })
}

// Processors, MemoryMb and DiskGb are what a machine has when nothing else is said.
func Processors(x api.VirtualMachine) int { return given(x.Cpus, 2) }

// MemoryMb is the memory that the system in x sees.
func MemoryMb(x api.VirtualMachine) int { return given(x.MemoryMb, 2048) }

// DiskGb is the size of its first disk.
func DiskGb(x api.VirtualMachine) int { return given(x.DiskGb, 20) }

func given(v *int, otherwise int) int {
	if v == nil {
		return otherwise
	}
	return *v
}

// Firmware is how x starts on this kind of processor.
func Firmware(x api.VirtualMachine) api.VirtualMachineFirmware {
	if x.Firmware != nil && *x.Firmware != "" {
		return *x.Firmware
	}
	if runtime.GOARCH == "arm64" {
		return api.VirtualMachineFirmwareUefi
	}
	return api.VirtualMachineFirmwareBios
}

// MachineAddress is the hardware address of x. It follows the uuid, so that systems
// with a license or a lease for it do not notice another name.
func MachineAddress(x api.VirtualMachine) string {
	id := Str(x.Uuid)
	if id == "" {
		id = x.Name
	}
	h := sha256.Sum256([]byte("virtual machine " + id))
	return fmt.Sprintf("52:54:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3])
}

// MachineNetwork finds the network that a machine is in. A network that a DHCP server
// tells the firewall about is not known here.
func MachineNetwork(c Config, x api.VirtualMachine) (netip.Prefix, bool) {
	return ContainerNetwork(c, api.Container{Interface: x.Interface, Address: x.Address})
}

func (v *checker) machines() {
	ifaces, used, containers := map[string]api.Interface{}, map[string]string{}, map[string]bool{}
	for _, i := range v.c.Interfaces {
		ifaces[i.Name] = i
	}
	for _, x := range Containers(v.c) {
		used[x.Address], containers[x.Name] = x.Name, true
	}
	list := Machines(v.c)
	keys(v, "virtualMachines", list, func(x api.VirtualMachine) string { return x.Name }, containerRE,
		"Use up to 31 small letters, digits and dashes, starting with a letter")
	for _, x := range list {
		p := func(f ...string) []string { return append(at("virtualMachines", x.Name), f...) }
		if containers[x.Name] {
			v.add(p("name"), "There is already a container %s. Their data would be in the same place, so use another name", x.Name)
		}
		v.place(ifaces, used, x.Name, x.Interface, x.Address, true, p)
		between := func(field string, n *int, from, to int) {
			if n != nil && (*n < from || *n > to) {
				v.add(p(field), "Use a number between %d and %d", from, to)
			}
		}
		between("cpus", x.Cpus, 1, 64)
		between("memoryMb", x.MemoryMb, 256, 1<<20)
		between("diskGb", x.DiskGb, 1, 1<<16)
		v.download(p, "image", x.Image, "imageSha256", x.ImageSha256)
		v.download(p, "installer", x.Installer, "installerSha256", x.InstallerSha256)
		seen := map[string]bool{MainDisk: true, InstallerDisk: true, setupDisk: true}
		for _, d := range List(x.Disks) {
			if !diskRE.MatchString(d.Name) || seen[d.Name] {
				v.add(p("disks", d.Name), "%q is used already or is not a name for a disk. Use up to 16 small letters, digits and dashes, such as data", d.Name)
			}
			if d.SizeGb < 1 || d.SizeGb > 1<<16 {
				v.add(p("disks", d.Name, "sizeGb"), "Use a number between 1 and %d", 1<<16)
			}
			seen[d.Name] = true
		}
		if f := x.Firmware; f != nil && *f != "" && !f.Valid() {
			v.add(p("firmware"), "%q is not a way to start", *f)
		}
		if d := x.Devices; d != nil && *d != "" && !d.Valid() {
			v.add(p("devices"), "%q is not known", *d)
		}
		if a := Str(x.App); a != "" && !appRE.MatchString(a) {
			v.add(p("app"), "%q is not the name of an app", a)
		}
		v.firstStart(x, p)
	}
}

// firstStart checks what a machine is told when it starts for the first time.
func (v *checker) firstStart(x api.VirtualMachine, p func(f ...string) []string) {
	user := Str(x.Login)
	if user != "" && (!guestRE.MatchString(user) || user == "root") {
		v.add(p("login"), "%q cannot be the name of this user. Use small letters, digits and dashes, and not root", user)
	}
	if user == "" && (Str(x.Password) != "" || len(List(x.SshKeys)) > 0) {
		v.add(p("login"), "Name the user that the password and the SSH keys are for")
	}
	if strings.ContainsFunc(Str(x.Password), unicode.IsControl) {
		v.add(p("password"), "A password cannot have line breaks or control characters")
	}
	for _, k := range List(x.SshKeys) {
		if len(k) > 8192 || !guestKeyRE.MatchString(k) {
			v.add(p("sshKeys"), "This is not a public SSH key. Paste the line from a file such as id_ed25519.pub")
		}
	}
	s := Str(x.Setup)
	if s != "" && !strings.HasPrefix(s, "#!") && !strings.HasPrefix(s, "#cloud-config\n") && !strings.HasPrefix(s, "#cloud-config\r\n") {
		v.add(p("setup"), "Start with #! for a script, or with the line #cloud-config for settings")
	}
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && !strings.ContainsRune("\n\r\t", r) }) {
		v.add(p("setup"), "Use text only. There are control characters in it")
	}
	if len(s) > maxSetup {
		v.add(p("setup"), "Use at most %d kB", maxSetup>>10)
	}
}

// download checks the address of a file. Nobody in between may change a system that
// runs here.
func (v *checker) download(p func(f ...string) []string, field string, address *string, sumField string, sum *string) {
	a, s := Str(address), Str(sum)
	if s != "" && !sumRE.MatchString(s) {
		v.add(p(sumField), "A SHA-256 has 64 digits and small letters from a to f")
	}
	if a == "" {
		return
	}
	u, err := url.Parse(a)
	switch {
	case err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || len(a) > 2000 || strings.ContainsFunc(a, func(r rune) bool { return unicode.IsControl(r) || r == ' ' }):
		v.add(p(field), "%q is not the address of a file, such as https://example.com/system.qcow2", a)
	case u.Scheme == "http" && s == "":
		v.add(p(sumField), "Give the SHA-256 of the file, because nothing protects a download with http")
	}
}

// HoldsMachines reports whether a virtual machine can be a device in the network of i.
// A Wi-Fi access point accepts only its client, and nobody behind it.
func HoldsMachines(i api.Interface) bool {
	return CarriesEthernet(i.Type) && (!WifiClient(i) || Bool(Wifi(i).FourAddress))
}
