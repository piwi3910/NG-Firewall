package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var (
	iqnRE     = regexp.MustCompile(`^(iqn\.\d{4}-\d{2}\.[a-z0-9][a-z0-9.-]*(:[^\s/]+)?|(eui|naa)\.[0-9A-Fa-f]{16,32})$`)
	nqnRE     = regexp.MustCompile(`^nqn\.\d{4}-\d{2}\.[^\s/]+$`)
	datasetRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$`)
)

// defaultDiskGb is the size of a volume of TrueNAS when nothing else is said.
const defaultDiskGb = 20

// StorageProfiles lists the storage profiles of c.
func StorageProfiles(c Config) []api.StorageProfile { return List(c.StorageProfiles) }

// StorageProfile finds a storage profile by its name.
func StorageProfile(c Config, name string) (api.StorageProfile, bool) {
	l := StorageProfiles(c)
	i := slices.IndexFunc(l, func(p api.StorageProfile) bool { return p.Name == name })
	if i < 0 {
		return api.StorageProfile{}, false
	}
	return l[i], true
}

// StorageID is what the disks of p are kept under. It stays with another name, but not
// when the disks become volumes of TrueNAS, because then they are others.
func StorageID(p api.StorageProfile) string {
	id := idOf(p.Uuid, "storage profile "+p.Name)
	if p.Type == api.StorageProfileTypeTruenas {
		id += "-truenas"
	}
	return id
}

func idOf(uuid *string, otherwise string) string {
	if s := Str(uuid); s != "" {
		return s
	}
	h := sha256.Sum256([]byte(otherwise))
	return hex.EncodeToString(h[:16])
}

// StoredDisk is a disk of a container or virtual machine on a storage profile.
type StoredDisk struct {
	ID, Workload, Profile string
	// Part is the companion that has it. Path is the name of a disk of a machine.
	Part, Path, Folder string
	SizeGb             int
	Machine, ReadOnly  bool
	Off                bool
}

// DisksOf lists the disks of x and its companions on storage profiles.
func DisksOf(x api.Container) []StoredDisk {
	var out []StoredDisk
	add := func(part string, l []api.ContainerDisk) {
		for _, d := range l {
			out = append(out, StoredDisk{ID: idOf(d.Uuid, "disk "+x.Name+" "+part+" "+d.Path), Workload: x.Name, Profile: d.Profile, Part: part, Path: d.Path,
				Folder: strings.Trim(Str(d.Folder), "/"), SizeGb: given(d.SizeGb, defaultDiskGb), ReadOnly: Bool(d.ReadOnly), Off: Bool(x.Disabled)})
		}
	}
	add("", List(x.Disks))
	for _, y := range Companions(x) {
		add(y.Name, List(y.Disks))
	}
	return out
}

// MachineDisk is a disk of a machine on a storage profile, if it is on one.
func MachineDisk(x api.VirtualMachine, d api.VirtualDisk) (StoredDisk, bool) {
	if Str(d.Profile) == "" {
		return StoredDisk{}, false
	}
	return StoredDisk{ID: idOf(d.Uuid, "disk "+x.Name+" "+d.Name), Workload: x.Name, Profile: *d.Profile, Path: d.Name, SizeGb: d.SizeGb, Machine: true, Off: Bool(x.Disabled)}, true
}

// StoredDisks lists all disks of c on storage profiles.
func StoredDisks(c Config) []StoredDisk {
	var out []StoredDisk
	for _, x := range Containers(c) {
		out = append(out, DisksOf(x)...)
	}
	for _, x := range Machines(c) {
		for _, d := range List(x.Disks) {
			if s, ok := MachineDisk(x, d); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// SharesFiles reports whether the disks of p are on a file system of the NAS. Linux cannot
// give those to a container that has users of its own.
func SharesFiles(p api.StorageProfile) bool {
	switch p.Type {
	case api.StorageProfileTypeNfs, api.StorageProfileTypeSmb:
		return true
	case api.StorageProfileTypeTruenas:
		t := StorageProtocol(p)
		return t == api.StorageProfileProtocolNfs || t == api.StorageProfileProtocolSmb
	}
	return false
}

// StorageProtocol is how the disks of a TrueNAS are reached.
func StorageProtocol(p api.StorageProfile) api.StorageProfileProtocol {
	if p.Protocol == nil || *p.Protocol == "" {
		return api.StorageProfileProtocolNfs
	}
	return *p.Protocol
}

// HostUsers reports whether x runs with the users of the firewall, because of its disks.
func HostUsers(c Config, x api.Container) bool {
	return slices.ContainsFunc(DisksOf(x), func(d StoredDisk) bool {
		p, ok := StorageProfile(c, d.Profile)
		return ok && SharesFiles(p)
	})
}

// cleanText reports whether s can be in the options of a mount.
func cleanText(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) })
}

func (v *checker) storage() {
	list := StorageProfiles(v.c)
	known := keys(v, "storageProfiles", list, func(p api.StorageProfile) string { return p.Name }, nameRE, nameRule)
	targets := map[string]string{}
	for _, x := range list {
		p := func(f string) []string { return at("storageProfiles", x.Name, f) }
		if !x.Type.Valid() {
			v.add(p("type"), "%q is not a type of storage", x.Type)
			continue
		}
		need := func(field string, s *string, what string) bool {
			if Str(s) == "" {
				v.add(p(field), "Enter %s", what)
				return false
			}
			if !cleanText(*s) || len(*s) > 1000 && field != "certificate" {
				v.add(p(field), "Use text without control characters")
				return false
			}
			return true
		}
		v.storageServer(x, p)
		block := x.Type == api.StorageProfileTypeIscsi || x.Type == api.StorageProfileTypeNvmeTcp
		switch x.Type {
		case api.StorageProfileTypeNfs:
			if need("share", x.Share, "the exported path, such as /volume1/apps") && (!strings.HasPrefix(*x.Share, "/") || strings.ContainsAny(*x.Share, "\\,")) {
				v.add(p("share"), "An exported path starts with a slash, such as /volume1/apps")
			}
			if x.NfsVersion != nil && *x.NfsVersion != "" && !x.NfsVersion.Valid() {
				v.add(p("nfsVersion"), "Use 4 or 3")
			}
		case api.StorageProfileTypeSmb:
			if need("share", x.Share, "the name of the share, such as apps") && strings.ContainsAny(strings.Trim(*x.Share, "/"), "\\:,") {
				v.add(p("share"), "Enter only the name of the share, such as apps")
			}
			need("username", x.Username, "the user")
			need("password", x.Password, "the password")
			if x.Encryption != nil && *x.Encryption != "" && !x.Encryption.Valid() {
				v.add(p("encryption"), "Use required or off")
			}
		case api.StorageProfileTypeIscsi:
			if need("target", x.Target, "the name of the target, such as iqn.2005-10.org.freenas.ctl:apps") && !iqnRE.MatchString(*x.Target) {
				v.add(p("target"), "%q is not the name of a target, such as iqn.2005-10.org.freenas.ctl:apps", *x.Target)
			}
			if n := len(Str(x.Password)); Str(x.Username) != "" && (n < 12 || n > 255 || !cleanText(*x.Password)) {
				v.add(p("password"), "A secret for CHAP has at least 12 characters")
			} else if Str(x.Username) == "" && n > 0 {
				v.add(p("username"), "Enter the user that the secret belongs to")
			}
		case api.StorageProfileTypeNvmeTcp:
			if need("target", x.Target, "the name of the subsystem, such as nqn.2011-06.com.truenas:apps") && !nqnRE.MatchString(*x.Target) {
				v.add(p("target"), "%q is not the name of a subsystem, such as nqn.2011-06.com.truenas:apps", *x.Target)
			}
			if x.Lun != nil && *x.Lun == 0 {
				v.add(p("lun"), "The first namespace is 1")
			}
		case api.StorageProfileTypeTruenas:
			v.trueNAS(x, p, need)
		}
		if f := Str(x.Folder); f != "" && !folderName(f) {
			v.add(p("folder"), "%q is not a folder in the share, such as kuvryn-guard", f)
		}
		if block {
			if Clustered(v.c) {
				v.add(p("type"), "Only one member of a cluster could use such a disk, and the other one would destroy it. Use NFS or SMB")
			}
			lun := strconv.Itoa(given(x.Lun, 0))
			if x.Type == api.StorageProfileTypeNvmeTcp {
				lun = strconv.Itoa(given(x.Lun, 1))
			}
			if other, dup := targets[Str(x.Target)+" "+lun]; dup && Str(x.Target) != "" {
				v.add(p("target"), "%s uses this disk already", other)
			}
			targets[Str(x.Target)+" "+lun] = x.Name
		}
	}
	use := func(d StoredDisk, p func(f string) []string) {
		ref(v, known, "storage profile", d.Profile, p("profile"))
		x, ok := known[d.Profile]
		if !ok {
			return
		}
		shares := x.Type == api.StorageProfileTypeNfs || x.Type == api.StorageProfileTypeSmb
		if d.Folder != "" && !shares {
			v.add(p("folder"), "Only NFS and SMB have folders that exist already")
		} else if d.Folder != "" && !folderName(d.Folder) {
			v.add(p("folder"), "%q is not a folder in the share, such as media/films", d.Folder)
		}
		if d.SizeGb < 1 || d.SizeGb > 1<<20 {
			v.add(p("sizeGb"), "Use a number between 1 and %d", 1<<20)
		}
	}
	for _, x := range Containers(v.c) {
		for _, d := range DisksOf(x) {
			use(d, func(f string) []string {
				if d.Part != "" {
					return at("containers", x.Name, "companions", d.Part, "disks", d.Path, f)
				}
				return at("containers", x.Name, "disks", d.Path, f)
			})
		}
	}
	for _, x := range Machines(v.c) {
		for _, d := range List(x.Disks) {
			if s, ok := MachineDisk(x, d); ok {
				use(s, func(f string) []string { return at("virtualMachines", x.Name, "disks", d.Name, f) })
			}
		}
	}
}

// folderName reports whether s is a path inside a share.
func folderName(s string) bool {
	s = strings.Trim(s, "/")
	return s != "" && s != "." && path.Clean(s) == s && s != ".." && !strings.HasPrefix(s, "../") && cleanText(s) && len(s) <= 500
}

func (v *checker) storageServer(x api.StorageProfile, p func(string) []string) {
	s := Str(x.Server)
	host, port := s, ""
	if h, n, err := net.SplitHostPort(s); err == nil {
		host, port = h, n
	}
	if x.Type == api.StorageProfileTypeNfs || x.Type == api.StorageProfileTypeSmb {
		host, port = s, ""
	}
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	n, bad := strconv.ParseUint(port, 10, 16)
	switch {
	case s == "":
		v.add(p("server"), "Enter the name or the address of the storage system")
	case err != nil && !HostName(strings.ToLower(host)):
		v.add(p("server"), "%q is not a name or an address", s)
	case port != "" && (bad != nil || n == 0):
		v.add(p("server"), "%q is not a port", port)
	}
}

func (v *checker) trueNAS(x api.StorageProfile, p func(string) []string, need func(string, *string, string) bool) {
	need("username", x.Username, "the user that the API key belongs to")
	need("apiKey", x.ApiKey, "the API key")
	if need("pool", x.Pool, "the pool, such as tank") && !datasetRE.MatchString(*x.Pool) {
		v.add(p("pool"), "%q is not the name of a pool", *x.Pool)
	}
	if need("dataset", x.Dataset, "the dataset for the disks, such as kuvryn-guard") && !datasetRE.MatchString(*x.Dataset) {
		v.add(p("dataset"), "Use a dataset directly below the pool, and only its own name, such as kuvryn-guard")
	}
	if x.Protocol != nil && *x.Protocol != "" && !x.Protocol.Valid() {
		v.add(p("protocol"), "%q is not known", *x.Protocol)
	}
	if x.ServerTls != nil && *x.ServerTls != "" && !x.ServerTls.Valid() {
		v.add(p("serverTls"), "Use verify or no-verify")
	}
	if s := Str(x.Certificate); s != "" {
		if b, _ := pem.Decode([]byte(s)); b == nil || b.Type != "CERTIFICATE" {
			v.add(p("certificate"), "This is not a certificate in PEM format")
		}
	}
	if StorageProtocol(x) == api.StorageProfileProtocolSmb {
		need("smbUsername", x.SmbUsername, "the user for the shares")
		need("smbPassword", x.SmbPassword, "the password of that user")
	}
	if Clustered(v.c) && !SharesFiles(x) {
		v.add(p("protocol"), "Only one member of a cluster could use such a disk, and the other one would destroy it. Use NFS or SMB")
	}
}
