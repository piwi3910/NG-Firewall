package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Most updates change only our own programs. Those go into the running system:
// the kernel, the rules, connections and tunnels stay, and only programs that
// changed start again. If something does not work afterwards, the packages of
// before are installed again. The other system is a backup meanwhile, and gets a
// copy of the running one now and then.

const (
	// The backup is renewed before the update that would leave it further behind.
	backupPatches = 5
	backupAge     = 7 * 24 * time.Hour

	// What is only needed for a moment. Programs have to run from there, so it
	// is not below /run.
	workDir = "/var/cache/kvguard-update"
	ours    = "kvguard"
)

// startFiles are the files of our package that count when the machine starts. A
// change of one has to prove itself with a restart, while the old system is there.
var startFiles = []string{
	"/usr/share/initramfs-tools/", "/usr/lib/modprobe.d/", "/usr/lib/systemd/networkd.conf.d/",
	"/usr/lib/systemd/system/kvguard-boot.service", "/usr/lib/systemd/system/kvguard-trial.service", "/usr/lib/systemd/system/kvguard-rules.service",
	"/usr/lib/systemd/system/usr.mount", "/usr/lib/systemd/system/boot.mount",
}

// plan is how an update goes into the running system, or why it needs a restart.
type plan struct {
	restart  string
	packages []string // of ours, to install
	replaced []string // those that are installed already
}

type planned struct{ upgraded, added, removed []string }

// readPlan reads what apt-get would do.
func readPlan(out string) planned {
	var p planned
	for l := range strings.Lines(out) {
		// Such as "Inst kvguard [1.0] (1.1 localhost [amd64])", without the first
		// brackets for a new package.
		f := strings.Fields(l)
		switch {
		case len(f) > 2 && f[0] == "Inst" && strings.HasPrefix(f[2], "["):
			p.upgraded = append(p.upgraded, f[1])
		case len(f) > 2 && f[0] == "Inst":
			p.added = append(p.added, f[1])
		case len(f) > 1 && (f[0] == "Remv" || f[0] == "Purg"):
			p.removed = append(p.removed, f[1])
		}
	}
	return p
}

// isOurs also knows the packages with the names of before, see packaging/build-former.sh.
func isOurs(name string) bool {
	first, _, _ := strings.Cut(name, "-")
	return first == ours || first == "ngfw"
}

// newFirmware reports whether a package has firmware that is not here yet. Nothing uses
// it before a driver asks, so it needs no restart. A newer one waits for the next restart.
func newFirmware(name string) bool {
	if !strings.HasPrefix(name, "firmware-") {
		return false
	}
	_, err := packageVersion("/", name)
	return err != nil
}

func simulate(args ...string) (planned, error) {
	out, err := run("apt-get", append(append([]string{"-s"}, aptOptions(workDir)...), args...)...)
	return readPlan(out), err
}

func planLive(m Manifest) (p plan, err error) {
	if why := m.Restart(); why != "" {
		p.restart = why
		return p, nil
	}
	if err := errors.Join(os.RemoveAll(workDir), os.MkdirAll(workDir, 0o700), prepareApt(workDir, packagesDir())); err != nil {
		return p, err
	}
	if _, err := run("apt-get", append(append([]string{"-q"}, aptOptions(workDir)...), "update")...); err != nil {
		return p, err
	}
	for _, x := range m.Install {
		if isOurs(x) || newFirmware(x) {
			p.packages = append(p.packages, x)
		}
	}
	if m.Module == "" && !slices.Contains(p.packages, ours) {
		return p, errors.New("the update does not have our own package")
	}
	will, err := simulate(append([]string{"install"}, p.packages...)...)
	if err != nil {
		return p, err
	}
	if other := slices.DeleteFunc(slices.Clone(will.upgraded), isOurs); len(other) > 0 {
		p.restart = "it needs a newer version of " + strings.Join(other, ", ")
	} else if len(will.removed) > 0 {
		p.restart = "it takes away " + strings.Join(will.removed, ", ")
	}
	if p.restart != "" {
		return p, nil
	}
	p.replaced = slices.DeleteFunc(will.upgraded, func(x string) bool { return !isOurs(x) })
	if m.Module != "" {
		return p, nil
	}
	fresh := filepath.Join(workDir, "new")
	if err := unpackOurs(m, fresh); err != nil {
		return p, err
	}
	if out, err := exec.Command(filepath.Join(fresh, "usr/sbin/kvguardd"), "-check", "-state", configDir).CombinedOutput(); err != nil {
		return p, fmt.Errorf("the new version cannot use the configuration of this firewall: %w: %s", err, bytes.TrimSpace(out))
	}
	changed, err := changesStart(fresh)
	if err == nil && len(changed) > 0 {
		p.restart = "it changes how the firewall starts"
		fmt.Println("changed for the start:", strings.Join(changed, " "))
	}
	return p, errors.Join(err, os.RemoveAll(fresh))
}

func unpackOurs(m Manifest, dir string) error {
	for f := range m.Files {
		if strings.HasPrefix(f, ours+"_") && strings.HasSuffix(f, ".deb") {
			_, err := run("dpkg-deb", "-x", filepath.Join(packagesDir(), f), dir)
			return err
		}
	}
	return errors.New("the update does not have our own package")
}

// changesStart compares the files that count for the start with those in dir.
func changesStart(dir string) ([]string, error) {
	counts := func(f string) bool {
		return slices.ContainsFunc(startFiles, func(p string) bool {
			return f == p || strings.HasSuffix(p, "/") && strings.HasPrefix(f, p)
		})
	}
	now, err := sums("/", counts, ours)
	if err != nil {
		return nil, err
	}
	next := map[string]string{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		f := strings.TrimPrefix(p, dir)
		if err != nil || !d.Type().IsRegular() || !counts(f) {
			return err
		}
		next[f], err = sum(p)
		return err
	})
	return differences(now, next), err
}

func sum(file string) (string, error) {
	b, err := os.ReadFile(file)
	return fmt.Sprintf("%x", sha256.Sum256(b)), err
}

// sums returns the hashes of the files of packages.
func sums(root string, which func(string) bool, packages ...string) (map[string]string, error) {
	out, err := run("dpkg-query", append([]string{"-L"}, packages...)...)
	if err != nil {
		return nil, err
	}
	all := map[string]string{}
	for l := range strings.Lines(out) {
		f := strings.TrimSpace(l)
		if !strings.HasPrefix(f, "/") || !which(f) {
			continue
		}
		p := filepath.Join(root, f)
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if all[f], err = sum(p); err != nil {
			return nil, err
		}
	}
	return all, nil
}

func differences(a, b map[string]string) []string {
	var out []string
	for f, h := range a {
		if b[f] != h {
			out = append(out, f)
		}
	}
	for f := range b {
		if _, ok := a[f]; !ok {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

const sshSettings = "/etc/ssh/sshd_config.d/10-ngfw.conf"

// programs returns the hashes of what services use. Images of modules have their
// own names, and the module that uses one knows when it changed.
func programs() (map[string]string, error) {
	installed, err := installedOfOurs()
	if err != nil {
		return nil, err
	}
	all, err := sums("/", func(f string) bool { return !strings.HasPrefix(f, "/usr/share/") }, installed...)
	if err == nil {
		all[sshSettings], _ = sum(sshSettings)
	}
	return all, err
}

func installedOfOurs() ([]string, error) {
	out, err := run("dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${Package}\n", ours+"*")
	var names []string
	for l := range strings.Lines(out) {
		if f := strings.Fields(l); len(f) == 2 && len(f[0]) > 1 && f[0][0] == 'i' && f[0][1] != 'n' && isOurs(f[1]) {
			names = append(names, f[1])
		}
	}
	return names, err
}

// onlyHere makes /usr writable for the program after it and nobody else. The
// kernel stays as it is, so its first file system needs no change either. Services
// of new packages do not start: the control service starts what is used.
const onlyHere = `set -e
if mountpoint -q /usr; then mount -o remount,bind,rw /usr; fi
if [ -e /usr/sbin/update-initramfs ]; then mount --bind /bin/true /usr/sbin/update-initramfs; fi
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
code=0
"$@" || code=$?
rm -f /usr/sbin/policy-rc.d
exit $code`

// inRunning runs programs that change the running system.
func inRunning(progress func(int)) inside {
	return inside{[]string{"unshare", "--mount", "--propagation", "private", "sh", "-c", onlyHere, "update"}, []string{"KVGUARD_LIVE=1"}, progress}
}

// live brings the running system to the version of the update.
func (r root) live(ctx context.Context, s State, m Manifest, p plan) (err error) {
	defer os.RemoveAll(workDir)
	// What waits there for a restart must not get lost, so it comes along below.
	// A module can be taken back without the other system.
	waits := s.ready(r.system) != nil
	if !waits && m.Module == "" && s.backupDue(other(r.system), time.Now()) {
		_ = Job{Step: StepBackup}.save()
		if err := r.backup(&s, func(n int) { _ = Job{Step: StepBackup, Percent: n}.save() }); err != nil {
			return fmt.Errorf("the backup on the other partition: %w", err)
		}
	}
	installing(20)
	name := ours
	if m.Module != "" {
		name = modulePackage(m.Module)
	}
	from, err := packageVersion("/", name)
	if err != nil {
		return err
	}
	before, err := look(ctx)
	if err != nil {
		return fmt.Errorf("asking the control service: %w", err)
	}
	old, err := programs()
	if err != nil {
		return err
	}
	if err := repack(p.replaced); err != nil {
		return fmt.Errorf("keeping the packages of this version: %w", err)
	}
	if err := saveConfig(r.system); err != nil {
		return fmt.Errorf("keeping a copy of the configuration: %w", err)
	}
	s.Live = &Live{System: r.system, From: from, To: m.Version, Time: time.Now(), Before: before, Module: m.Module}
	if err := s.save(); err != nil {
		return err
	}
	unix.Sync()
	installing(40)
	problem := ""
	in := inRunning(func(n int) { installing(40 + n*40/100) })
	if err := in.run(append(append([]string{"apt-get", "-q", "-y"}, aptOptions(workDir)...), append([]string{"install"}, p.packages...)...)...); err != nil {
		problem = "It could not be installed: " + err.Error()
	} else if err := in.run(Command, "finish"); err != nil {
		problem = "It could not be completed: " + err.Error()
	}
	if problem == "" {
		_ = Job{Step: StepCheck}.save()
		// Containers may need a while to start from a new image.
		limit := time.Duration(secondsForTrial()) * time.Second / 3
		if err := restartChanged(ctx, old); err != nil {
			slog.Error("not everything started again", "error", err)
			limit = min(limit, 2*steady) // it rarely gets better by waiting
		}
		if problem, err = prove(ctx, before, uptime()+limit); err != nil {
			return err // the machine is being switched off, and the next start undoes this
		}
	}
	if problem != "" {
		slog.Error("the new version does not work, going back", "problem", problem)
		return errors.Join(errors.New(problem), r.undoLive(&s, problem, true))
	}
	if err := r.keepLive(&s, m); err != nil || !waits {
		return err
	}
	if err := r.follow(&s, m); err != nil {
		// The running system is good. The other one is made again when needed.
		slog.Error("the system that waits for a restart cannot follow", "error", err)
		return forget(r, &s)
	}
	return nil
}

// follow brings the system that waits for a restart to the version that the
// running one has now.
func (r root) follow(s *State, m Manifest) error {
	name := other(r.system)
	installing(90)
	version, err := r.installIn(name, m, func(int) {})
	if err != nil {
		return err
	}
	x := s.find(name)
	x.Version, x.Installed = version, time.Now()
	unix.Sync()
	return errors.Join(s.save(), writeMenu(r, s.Systems))
}

func (r root) keepLive(s *State, m Manifest) error {
	if m.Module != "" {
		s.Last = &Last{Version: s.Live.To, From: s.Live.From, Time: time.Now(), Live: true, Module: m.Module}
		s.Live = nil
		slog.Info("the new version of the module is good and stays", "module", m.Module, "version", m.Version)
		return errors.Join(s.save(), os.RemoveAll(previousDir()), os.RemoveAll(savedDir(r.system)))
	}
	x := s.find(r.system)
	if x == nil {
		s.Systems = append(s.Systems, System{Name: r.system})
		x = &s.Systems[len(s.Systems)-1]
	}
	now := time.Now()
	x.Version, x.Installed, x.Started, x.Failed, x.Reason = s.Live.To, now, true, false, ""
	waiting, err := waitingOf(m)
	if err != nil {
		slog.Error("cannot tell which parts of Debian are newer", "error", err)
	}
	if len(waiting) == 0 {
		x.Since = time.Time{}
	} else if len(x.Waiting) == 0 {
		x.Since = now
	}
	x.Waiting = waiting
	s.Last = &Last{Version: s.Live.To, From: s.Live.From, Time: now, Live: true}
	s.Live = nil
	s.Patches++
	err = errors.Join(s.save(), writeMenu(r, s.Systems), os.RemoveAll(previousDir()), os.RemoveAll(savedDir(r.system)))
	slog.Info("the new version is good and stays", "version", x.Version)
	if _, e := os.Stat(ConfirmedDir); e == nil {
		_, e = run("run-parts", ConfirmedDir)
		err = errors.Join(err, e)
	}
	return err
}

// waitingOf returns the packages of the update that are not ours and that the
// running system does not have yet.
func waitingOf(m Manifest) ([]string, error) {
	a, err := simulate(append([]string{"install"}, m.Install...)...)
	if err != nil {
		return nil, err
	}
	b, err := simulate("dist-upgrade")
	all := slices.Concat(a.upgraded, a.added, b.upgraded, b.added)
	slices.Sort(all)
	return slices.DeleteFunc(slices.Compact(all), isOurs), err
}

// undoLive installs the packages of before again. When the machine starts, no
// service runs yet, and those that are to run follow by themselves.
func (r root) undoLive(s *State, reason string, running bool) error {
	l := s.Live
	now, err := programs()
	if err != nil {
		slog.Error("reading the installed programs", "error", err) // all of them start again then
	}
	if running {
		// Traffic goes on without it, and it must not change the configuration now.
		if _, err := run("systemctl", "stop", "kvguardd.service"); err != nil {
			slog.Error("stopping the control service", "error", err)
		}
	}
	files, err := filepath.Glob(filepath.Join(previousDir(), "*.deb"))
	if err == nil && len(files) == 0 {
		err = errors.New("the packages of the version before are gone")
	}
	if err == nil {
		in := inRunning(func(int) {})
		err = errors.Join(in.run(append([]string{"dpkg", "--install", "--force-downgrade", "--force-confold"}, files...)...), in.run(Command, "finish"), readable(r.system))
		// Packages that came with the new version may be half there.
		_ = in.run("dpkg", "--configure", "-a")
	}
	if running {
		err = errors.Join(err, restartChanged(context.Background(), now))
	} else {
		_, e := run("systemctl", "daemon-reload")
		err = errors.Join(err, e)
	}
	if err != nil {
		return fmt.Errorf("version %s did not come back completely: %w", l.From, err)
	}
	s.Live, s.Last = nil, &Last{Version: l.To, From: l.From, Undone: true, Reason: reason, Time: time.Now(), Live: true, Module: l.Module}
	if err := s.save(); err != nil {
		return err
	}
	slog.Info("the version before is back", "version", l.From)
	return errors.Join(os.RemoveAll(previousDir()), os.RemoveAll(savedDir(r.system)))
}

// repack makes packages of what is installed, because nobody keeps those that an
// installation came from. None has files that a person changes.
func repack(names []string) error {
	dir := previousDir()
	if err := errors.Join(os.RemoveAll(dir), os.MkdirAll(dir, 0o700)); err != nil {
		return err
	}
	for _, n := range names {
		if err := repackOne(n, dir); err != nil {
			return errors.Join(err, os.RemoveAll(dir))
		}
	}
	unix.Sync()
	return nil
}

func repackOne(name, dir string) error {
	tree := filepath.Join(dir, name)
	control := filepath.Join(tree, "DEBIAN")
	if err := errors.Join(os.Mkdir(tree, 0o755), os.Mkdir(control, 0o755)); err != nil {
		return err
	}
	defer os.RemoveAll(tree)
	out, err := run("dpkg-query", "-L", name)
	if err != nil {
		return err
	}
	var list strings.Builder
	var size int64
	for l := range strings.Lines(out) {
		f := strings.TrimSpace(l)
		if !strings.HasPrefix(f, "/") || f == "/." {
			continue
		}
		fi, err := os.Lstat(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue // dpkg can be told to leave out documentation
		} else if err != nil {
			return err
		}
		size += fi.Size()
		list.WriteString("." + f + "\n")
	}
	// Once as files, and once as a package.
	if free, err := freeSpace(dir); err != nil {
		return err
	} else if free < 2*size+room/2 {
		return fmt.Errorf("the disk has only %d MB free", free>>20)
	}
	c := exec.Command("sh", "-c", `tar -C / --no-recursion -T - -cf - | tar -C "$1" -xpf -`, "sh", tree)
	c.Stdin = strings.NewReader(list.String())
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
	}
	status, err := run("dpkg-query", "-s", name)
	if err != nil {
		return err
	}
	var b strings.Builder
	for l := range strings.Lines(status + "\n") {
		if !strings.HasPrefix(l, "Status:") {
			b.WriteString(l)
		}
	}
	if err := os.WriteFile(filepath.Join(control, "control"), []byte(b.String()), 0o644); err != nil {
		return err
	}
	for _, f := range []string{"preinst", "postinst", "prerm", "postrm", "triggers"} {
		from, err := run("dpkg-query", "--control-path", name, f)
		if err != nil || from == "" {
			continue // most packages do not have all of them
		}
		if _, err := run("cp", "-p", from, filepath.Join(control, f)); err != nil {
			return err
		}
	}
	_, err = run("dpkg-deb", "--root-owner-group", "-Znone", "--build", tree, tree+".deb")
	return err
}

// backupDue says whether the other system is too far behind, or does not work.
func (s *State) backupDue(name string, now time.Time) bool {
	x := s.find(name)
	return x == nil || x.Failed || !x.Started || s.Patches >= backupPatches || now.Sub(x.Installed) > backupAge
}

// backup makes the other system a copy of the running one, which has proven
// itself. It is what runs before the update, so it is always one version behind.
func (r root) backup(s *State, progress func(int)) error {
	name := other(r.system)
	x := s.find(r.system)
	if x == nil {
		return errors.New("the running version is not in the list")
	}
	c := *x
	if err := r.copySystem(s, name, func(n int) { progress(n * 80 / 100) }); err != nil {
		return err
	}
	progress(80)
	// It is not in the list yet, so nobody can start it until all of this worked.
	if err := r.within(name, func(at string) error {
		// Mounted anew, so this reads what is on the disk.
		from, unmount, err := bindTemporarily("/")
		if err != nil {
			return err
		}
		if err := errors.Join(unlike(from, at, "usr", "boot"), unmount()); err != nil {
			return err
		}
		progress(95)
		in := inside{[]string{"chroot", at}, []string{"SYSTEMD_OFFLINE=1"}, func(int) {}}
		if err := in.run(Command, "entry"); err != nil {
			return err
		}
		if err := in.run("/usr/sbin/kvguardd", "-check", "-state", "/run/configuration"); err != nil {
			return fmt.Errorf("the copy cannot use the configuration of this firewall: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := saveConfig(name); err != nil {
		return err
	}
	c.Name, c.Installed, c.Started = name, time.Now(), true
	s.Systems = append(s.Systems, c)
	s.Patches = 0
	unix.Sync()
	return errors.Join(s.save(), writeMenu(r, s.Systems))
}

// Synchronize brings the other system to the version of the running one now,
// instead of before a later update.
func Synchronize() error {
	report := func(n int) { _ = Job{Step: StepSynchronize, Percent: n}.save() }
	report(0)
	r, s, err := ready()
	if err != nil {
		return err
	}
	if r.Mirror != nil && r.Mirror.First != nil {
		return errors.New("the drives are still being mirrored. Try again later")
	}
	if err := s.maySynchronize(r.system); err != nil {
		return err
	}
	// The copy shows the directory of the packages, which is there only during an update.
	if err := os.MkdirAll(packagesDir(), 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(packagesDir())
	return r.backup(&s, report)
}

func (s *State) maySynchronize(running string) error {
	if s.Trial != nil || s.Live != nil {
		return errors.New("the running version has not proven itself yet. Try again in a few minutes")
	}
	if x := s.ready(running); x != nil {
		return fmt.Errorf("version %s on partition %s waits for a restart and would be lost. Switch to it first", x.Version, strings.ToUpper(x.Name))
	}
	return nil
}

// service is a unit that runs.
type service struct {
	name, kind string
	files      []string // of the unit itself and its programs
	started    time.Duration
}

var pathRE = regexp.MustCompile(`path=(\S+)`)

// readServices reads the answer of systemctl show.
func readServices(out string) []service {
	var all []service
	for block := range strings.SplitSeq(out, "\n\n") {
		var s service
		active := false
		for l := range strings.Lines(block) {
			k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
			switch k {
			case "Id":
				s.name = v
			case "Type":
				s.kind = v
			case "FragmentPath":
				s.files = append(s.files, usr(v))
			case "DropInPaths":
				for _, f := range strings.Fields(v) {
					s.files = append(s.files, usr(f))
				}
			case "ExecStart":
				for _, m := range pathRE.FindAllStringSubmatch(v, -1) {
					s.files = append(s.files, usr(m[1]))
				}
			case "ActiveState":
				active = v == "active" || v == "activating" || v == "reloading"
			case "ExecMainStartTimestampMonotonic":
				n, _ := strconv.ParseInt(v, 10, 64)
				s.started = time.Duration(n) * time.Microsecond
			}
		}
		if active {
			all = append(all, s)
		}
	}
	return all
}

// usr returns the path that packages use.
func usr(path string) string {
	for _, d := range []string{"/lib/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(path, d) {
			return "/usr" + path
		}
	}
	return path
}

// stays says whether a service goes on although its unit changed. Ending it would
// cut a line, tunnels or the containers of the user, for a setting that can
// wait for the next start. None of them runs a program of ours.
func (s service) stays() bool {
	return s.kind == "oneshot" || s.name == unit || s.name == "kvguard-trial.service" || s.name == "kvguard-ipsec.service" || strings.HasPrefix(s.name, "kvguard-pppoe@") || strings.HasPrefix(s.name, "kvguard-openvpn@") || strings.HasPrefix(s.name, "kvguard-wifi-")
}

// needsRestart says which services still run what was before, in order.
func needsRestart(all []service, changed []string, since time.Duration) []string {
	var out []string
	for _, s := range all {
		if s.name == "kvguardd.service" || s.stays() || s.started >= since {
			continue
		}
		if slices.ContainsFunc(s.files, func(f string) bool { return slices.Contains(changed, f) }) {
			out = append(out, s.name)
		}
	}
	// The other member of a cluster takes over for that moment, so what this one
	// does has to be complete.
	slices.SortStableFunc(out, func(a, b string) int {
		last := func(x string) int {
			if x == "kvguard-cluster.service" {
				return 1
			}
			return 0
		}
		return last(a) - last(b)
	})
	return out
}

// restartChanged starts the services again whose programs are not those in old.
func restartChanged(ctx context.Context, old map[string]string) error {
	now, err := programs()
	if err != nil {
		return err
	}
	changed := differences(old, now)
	fmt.Println("changed:", strings.Join(changed, " "))
	if _, err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	var errs []error
	for _, f := range changed {
		if _, there := now[f]; !there {
			continue
		}
		var err error
		switch {
		case strings.HasPrefix(f, "/usr/lib/sysctl.d/"):
			_, err = run("/usr/lib/systemd/systemd-sysctl", f)
		case strings.HasPrefix(f, "/usr/lib/modules-load.d/"):
			_, err = run("/usr/lib/systemd/systemd-modules-load", f)
		case f == sshSettings:
			_, err = run("systemctl", "try-reload-or-restart", "ssh.service")
		}
		errs = append(errs, err)
	}
	since := monotonic()
	// It comes first: with a new version it may write other settings, and then
	// it starts the services that use them again itself.
	if _, err := run("systemctl", "restart", "kvguardd.service"); err != nil {
		return errors.Join(append(errs, err)...)
	}
	for end := uptime() + 2*time.Minute; uptime() < end && ctx.Err() == nil; {
		// It answers only once the configuration is in force.
		if _, err := look(ctx); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	out, err := run("systemctl", "show", "--property=Id,Type,FragmentPath,DropInPaths,ExecStart,ActiveState,ExecMainStartTimestampMonotonic", "kvguard*.service", "chrony.service")
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, u := range needsRestart(readServices(out), changed, since) {
		fmt.Println("starting again:", u)
		_, err := run("systemctl", "restart", u)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// monotonic is the clock of systemd.
func monotonic() time.Duration {
	var t unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &t)
	return time.Duration(t.Nano())
}
