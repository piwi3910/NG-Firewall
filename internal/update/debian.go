package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// The base OS is Debian: the kernel and every package that is not ours. Its
// updates come from the servers of Debian, which sign them, so nobody has to wait
// for a release of the firewall. They go into the other system, because many of
// them need a restart, and one that does not work is undone like any update.

const (
	debianResult  = "debian.json"
	debianKeyring = "/usr/share/keyrings/debian-archive-keyring.gpg"
	checkUnit     = "kvguard-debian-check.service"
	debianReason  = "it has newer parts of Debian"
)

// debianDir has the lists of what Debian offers.
func debianDir() string { return filepath.Join(Dir, "debian") }

// Package is a part of Debian with a newer version. From is empty for one that
// others need now.
type Package struct {
	Name     string `json:"name"`
	From     string `json:"from,omitempty"`
	To       string `json:"to"`
	Security bool   `json:"security,omitempty"`
}

// Debian is what the last look at the servers of Debian found.
type Debian struct {
	System   string    `json:"system"` // the one that was running
	Checked  time.Time `json:"checked"`
	Error    string    `json:"error,omitempty"`
	Packages []Package `json:"packages,omitempty"`
	Bytes    int64     `json:"bytes,omitempty"` // to download
	// Since is when there was something newer for the first time.
	Since time.Time `json:"since,omitzero"`
}

// besides returns what is newer than in other, a system that waits for a restart.
func (d Debian) besides(other *System) []Package {
	if other == nil {
		return d.Packages
	}
	return slices.DeleteFunc(slices.Clone(d.Packages), func(p Package) bool {
		return slices.ContainsFunc(other.Debian, func(q Package) bool { return p.Name == q.Name && p.To == q.To })
	})
}

// Security says whether some of it fixes security problems.
func (d Debian) Security() bool {
	return slices.ContainsFunc(d.Packages, func(p Package) bool { return p.Security })
}

func readDebian() Debian {
	var d Debian
	_ = store.ReadJSON(filepath.Join(Dir, debianResult), &d) // there is none before the first look
	return d
}

func debianSources(codename string) string {
	var b strings.Builder
	for _, s := range [][2]string{
		{"https://deb.debian.org/debian", codename},
		{"https://deb.debian.org/debian", codename + "-updates"},
		{"https://security.debian.org/debian-security", codename + "-security"},
	} {
		fmt.Fprintf(&b, "deb [signed-by=%s] %s %s main non-free-firmware\n", debianKeyring, s[0], s[1])
	}
	return b.String()
}

// osRelease reads a value of a system, such as VERSION_CODENAME.
func osRelease(at, key string) string {
	b, _ := os.ReadFile(filepath.Join(at, "usr/lib/os-release"))
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), key+"="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

// kernelRE takes the version out of a name such as vmlinuz-6.12.63+deb13-amd64.
var kernelRE = regexp.MustCompile(`^([0-9.]+)`)

// lastPackage returns when a part of Debian was installed last. The package
// manager writes the list of files of a package when it installs it.
func lastPackage(dir string) (last time.Time) {
	lists, _ := filepath.Glob(filepath.Join(dir, "*.list"))
	for _, f := range lists {
		if isOurs(strings.TrimSuffix(filepath.Base(f), ".list")) {
			continue
		}
		if st, err := os.Stat(f); err == nil && st.ModTime().After(last) {
			last = st.ModTime()
		}
	}
	return last
}

// baseVersion names the base of the running system, such as "Debian 13.3, Linux
// 6.12.63, packages of 2027-01-01". Security fixes change only the packages, so
// without the day nobody would see that they are in.
func baseVersion() string {
	out := debianVersion()
	if t := lastPackage("/var/lib/dpkg/info"); !t.IsZero() {
		out += ", packages of " + t.Format(time.DateOnly)
	}
	return out
}

func debianVersion() string {
	debian, _ := os.ReadFile("/etc/debian_version")
	out := "Debian " + strings.TrimSpace(string(debian))
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		// Debian keeps the version of the kernel itself in the version of the build.
		if x := regexp.MustCompile(`Debian ([0-9.]+)`).FindStringSubmatch(unix.ByteSliceToString(u.Version[:])); x != nil {
			return out + ", Linux " + x[1]
		}
		out += ", Linux " + kernelRE.FindString(unix.ByteSliceToString(u.Release[:]))
	}
	return out
}

var installRE = regexp.MustCompile(`^Inst (\S+) (?:\[(\S+)\] )?\((\S+) ([^)]*)\)`)

// readUpgrade reads what apt-get would do to the base OS.
func readUpgrade(out string) ([]Package, error) {
	var all []Package
	for l := range strings.Lines(out) {
		if name, ok := strings.CutPrefix(l, "Remv "); ok {
			if name, _, _ = strings.Cut(strings.TrimSpace(name), " "); isOurs(name) {
				return nil, fmt.Errorf("the newer parts of Debian do not go together with %s. A later version of Kuvryn Guard will bring them", name)
			}
		}
		x := installRE.FindStringSubmatch(l)
		if x == nil || isOurs(x[1]) {
			continue
		}
		all = append(all, Package{Name: x[1], From: x[2], To: x[3], Security: strings.Contains(x[4], "Debian-Security:")})
	}
	slices.SortFunc(all, func(a, b Package) int { return strings.Compare(a.Name, b.Name) })
	return all, nil
}

// readBytes adds up the sizes of what apt-get would download. A line is such as
// 'https://...' name_1.0_amd64.deb 1234 SHA256:...
func readBytes(uris string) int64 {
	var all int64
	for l := range strings.Lines(uris) {
		if f := strings.Fields(l); len(f) > 2 && strings.HasPrefix(f[0], "'") {
			n, _ := strconv.ParseInt(f[2], 10, 64)
			all += n
		}
	}
	return all
}

// forSystem makes the package manager work for the system at, from here.
func forSystem(at string) []string {
	return []string{"-o", "Dir::State::status=" + filepath.Join(at, "var/lib/dpkg/status")}
}

// refreshDebian downloads the lists.
func refreshDebian() error {
	codename := osRelease("/", "VERSION_CODENAME")
	if osRelease("/", "ID") != "debian" || codename == "" {
		return errors.New("this is not Debian")
	}
	dir := debianDir()
	if err := errors.Join(os.MkdirAll(filepath.Join(dir, "lists/partial"), 0o755),
		os.WriteFile(filepath.Join(dir, "update.list"), []byte(debianSources(codename)), 0o644)); err != nil {
		return err
	}
	args := append([]string{"-q"}, aptOptions(dir)...)
	// Otherwise an unreachable server is only a warning, and nothing seems to be new.
	args = append(args, "-o", "APT::Update::Error-Mode=any", "-o", "Acquire::Retries=2", "-o", "Acquire::https::Timeout=20", "update")
	_, err := run("apt-get", args...)
	return err
}

// CheckDebian looks which parts of Debian are newer and writes that down.
func CheckDebian() error {
	r, err := findRoot()
	if err != nil {
		return err
	}
	before := readDebian()
	d := Debian{System: r.system, Checked: time.Now()}
	if before.System == r.system {
		// What was found before is still true when Debian does not answer.
		d.Packages, d.Bytes, d.Since = before.Packages, before.Bytes, before.Since
	}
	if err := refreshDebian(); err != nil {
		d.Error = shorten(err.Error())
	} else if all, bytes, err := upgradeOf("/"); err != nil {
		d.Error = shorten(err.Error())
	} else {
		d.Packages, d.Bytes = all, bytes
		if len(all) == 0 {
			d.Since = time.Time{}
		} else if d.Since.IsZero() {
			d.Since = d.Checked
		}
	}
	return store.WriteJSON(filepath.Join(Dir, debianResult), d)
}

// shorten keeps the first problem that apt-get reports.
func shorten(s string) string {
	for l := range strings.Lines(s) {
		if i := strings.Index(l, "E: "); i >= 0 {
			return strings.TrimSpace(l[i+3:])
		}
	}
	return strings.TrimSpace(s)
}

// upgradeOf says what is newer for the system at, and how much to download.
func upgradeOf(at string) ([]Package, int64, error) {
	options := append(aptOptions(debianDir()), forSystem(at)...)
	out, err := run("apt-get", append(append([]string{"-s"}, options...), "dist-upgrade")...)
	if err != nil {
		return nil, 0, err
	}
	all, err := readUpgrade(out)
	if err != nil || len(all) == 0 {
		return nil, 0, err
	}
	uris, err := run("apt-get", append(append([]string{"-qq", "--print-uris", "-o", "Dir::Cache::archives=" + packagesDir()}, options...), "dist-upgrade")...)
	return all, readBytes(uris), err
}

// fetchDebian downloads what is newer for the system at.
func fetchDebian(at string, progress func(int)) error {
	in := inside{[]string{"env"}, nil, progress}
	return in.run(append(append(append([]string{"apt-get", "-q", "-y"}, aptOptions(debianDir())...), forSystem(at)...),
		"-o", "Dir::Cache::archives="+packagesDir(), "-o", "Acquire::Retries=3", "-o", "Debug::NoLocking=true", "--download-only", "dist-upgrade")...)
}

// InstallDebian brings the newest parts of Debian to the other system. With
// start, it restarts into that.
func InstallDebian(_ context.Context, start bool) error {
	_ = Job{Step: StepDownload}.save()
	r, s, err := ready()
	if err != nil {
		return err
	}
	if r.Mirror != nil && r.Mirror.First != nil {
		return errors.New("the drives are still being mirrored. Try again later")
	}
	if err := refreshDebian(); err != nil {
		return errors.New(shorten(err.Error()))
	}
	all, bytes, err := upgradeOf("/")
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return errors.Join(CheckDebian(), errors.New("the base OS is up to date"))
	}
	if free, err := freeSpace(Dir); err != nil {
		return err
	} else if free < bytes+room {
		return fmt.Errorf("the disk has %d MB free, and the update needs %d MB", free>>20, (bytes+room)>>20)
	}
	if err := errors.Join(os.RemoveAll(packagesDir()), os.MkdirAll(filepath.Join(packagesDir(), "partial"), 0o755)); err != nil {
		return err
	}
	defer os.RemoveAll(packagesDir())
	// Before the other system is touched, which is the way back until then.
	if err := fetchDebian("/", func(p int) { _ = Job{Step: StepDownload, Percent: p}.save() }); err != nil {
		return err
	}
	installing(0)
	name := other(r.system)
	if _, err := r.prepareBeside(&s, name); err != nil {
		return err
	}
	installing(30)
	version := ""
	err = r.within(name, func(at string) error {
		// If it waited for a restart already, it may need others.
		if err := fetchDebian(at, func(int) {}); err != nil {
			return err
		}
		if err := os.CopyFS(filepath.Join(packagesDir(), "debian"), os.DirFS(debianDir())); err != nil {
			return err
		}
		version, err = installDebianAt(at, func(p int) { installing(30 + p*65/100) })
		return err
	})
	if err != nil {
		return errors.Join(err, forget(r, &s))
	}
	unix.Sync()
	reason := debianReason
	if x := s.find(name); x != nil && x.Reason != "" {
		reason = x.Reason // a new version of the firewall is there too
	}
	s.Systems = append(slices.DeleteFunc(s.Systems, func(x System) bool { return x.Name == name }), System{Name: name, Version: version, Installed: time.Now(), Reason: reason, Debian: all})
	s.Patches = 0
	if err := errors.Join(s.save(), writeMenu(r, s.Systems)); err != nil || !start {
		return err
	}
	return Start(name)
}

func installDebianAt(at string, progress func(int)) (string, error) {
	policy := filepath.Join(at, "usr/sbin/policy-rc.d")
	if err := os.WriteFile(policy, []byte("#!/bin/sh\nexit 101\n"), 0o755); err != nil {
		return "", err
	}
	defer os.Remove(policy)
	in := inside{[]string{"chroot", at}, []string{"SYSTEMD_OFFLINE=1"}, progress}
	apt := func(args ...string) error {
		return in.run(append(append([]string{"apt-get", "-q", "-y"}, aptOptions("/run/update/debian")...),
			append([]string{"-o", "Dir::Cache::archives=/run/update", "-o", "Dpkg::Options::=--force-unsafe-io", "--no-download"}, args...)...)...)
	}
	if err := apt("dist-upgrade"); err != nil {
		return "", err
	}
	return completeAt(at, in, apt)
}
