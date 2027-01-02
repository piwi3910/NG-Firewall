// Package system puts rendered configuration in force on the machine.
package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// System applies configuration.
type System struct {
	// Root is prefixed to generated files, for tests.
	Root string
	// Services says whether to manage systemd units and settings of the host.
	// Without it only rules and files are written.
	Services bool
	// NoFastPath leaves out the kernel flow table, for kernels without it.
	NoFastPath bool
	// Tunnels manages VPN tunnels also without Services, for tests.
	Tunnels bool
	// Certificates is where the certificates are, when not in the usual place.
	Certificates string
	// Restarting runs before new rules load, whose counters start again. What it
	// returns runs after that, with whether they loaded.
	Restarting func(ctx context.Context) (done func(loaded bool))
}

// changes are the generated files that differ from before.
type changes struct {
	written, stale []string
	old            map[string]string // previous contents of all generated files
}

// appliers put in force what restarting a unit would interrupt. They run after
// the units.
var appliers = []func(s *System, ctx context.Context, r render.Rendered, ch changes) error{
	(*System).applyVPN,
}

func (s *System) ruleset(r render.Rendered) string {
	if s.NoFastPath {
		return r.Ruleset(nil)
	}
	return r.Ruleset(Present(r.Ports))
}

func run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		return "", fmt.Errorf("%s: %w: %s", name, err, msg)
	}
	return out.String(), nil
}

// Present returns those of names that exist as network interfaces.
func Present(names []string) []string {
	var out []string
	for _, n := range names {
		if _, err := net.InterfaceByName(n); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// Check lets the programs that will use the files judge them, without
// changing anything.
func (s *System) Check(ctx context.Context, r render.Rendered) error {
	if _, err := run(ctx, s.ruleset(r), "nft", "-c", "-f", "-"); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "kvguard-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for i, u := range r.Units {
		if len(u.Check) == 0 {
			continue
		}
		copied := filepath.Join(dir, fmt.Sprint(i))
		if err := os.WriteFile(copied, []byte(checked(r, u)), 0o600); err != nil {
			return err
		}
		if _, err := run(ctx, "", u.Check[0], append(slices.Clone(u.Check[1:]), copied)...); err != nil {
			return err
		}
	}
	return s.checkProxy(ctx, r, dir)
}

// checked is what the program of u judges.
func checked(r render.Rendered, u render.Unit) string {
	s := r.Files[u.Files[0]].Content
	for f, prefix := range u.Reread {
		if prefix == "" {
			continue
		}
		for l := range strings.Lines(r.Files[f].Content) {
			if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "#") {
				s += prefix + l
			}
		}
	}
	return s
}

// checkProxy lets the proxy judge a copy of its files in dir.
func (s *System) checkProxy(ctx context.Context, r render.Rendered, dir string) error {
	if _, ok := r.Files[render.ProxyFile]; !ok {
		return nil
	}
	places := []string{render.GeneratedDir, dir}
	if s.Certificates != "" {
		places = append(places, render.CertificateDir, s.Certificates)
	}
	// Who signed in does not matter here, and nobody may have done so yet.
	visitors := filepath.Join(dir, filepath.Base(render.VisitorFile))
	if err := os.WriteFile(visitors, nil, 0o600); err != nil {
		return err
	}
	move := strings.NewReplacer(append(places, render.VisitorFile, visitors)...)
	for path, f := range r.Files {
		if path != render.ProxyFile && !strings.HasPrefix(path, render.ProxySources) {
			continue
		}
		if err := os.WriteFile(move.Replace(path), []byte(move.Replace(f.Content)), 0o600); err != nil {
			return err
		}
	}
	_, err := run(ctx, "", "haproxy", "-c", "-q", "-f", move.Replace(render.ProxyFile))
	return err
}

// ReloadProxy lets the proxy read renewed certificates, if it runs.
func (s *System) ReloadProxy(ctx context.Context) error {
	if !s.Services {
		return nil
	}
	_, err := run(ctx, "", "systemctl", "try-reload-or-restart", render.ProxyUnit)
	return err
}

// Rules loads only the firewall rules. It is safe to call before the network
// is up.
func (s *System) Rules(ctx context.Context, r render.Rendered) error {
	done := func(bool) {}
	if s.Restarting != nil {
		done = s.Restarting(ctx)
	}
	_, err := run(ctx, s.ruleset(r), "nft", "-f", "-")
	done(err == nil)
	return err
}

// UpdateSets replaces the contents of address objects in the loaded rules.
func (s *System) UpdateSets(ctx context.Context, script string) error {
	if script == "" {
		return nil
	}
	_, err := run(ctx, script, "nft", "-f", "-")
	return err
}

// Elements returns the addresses in a set of the loaded rules.
func (s *System) Elements(ctx context.Context, set string) ([]string, error) {
	out, err := run(ctx, "", "nft", append(append([]string{"-j", "list", "set"}, strings.Fields(render.Table)...), set)...)
	if err != nil {
		return nil, err
	}
	return elements([]byte(out))
}

func elements(b []byte) ([]string, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []struct {
					Elem struct {
						Val string `json:"val"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, n := range doc.Nftables {
		if n.Set != nil {
			for _, e := range n.Set.Elem {
				out = append(out, e.Elem.Val)
			}
		}
	}
	return out, nil
}

// Apply puts r in force. Rules come before interfaces and services, so a new
// one is never reachable without them.
func (s *System) Apply(ctx context.Context, r render.Rendered) error {
	if s.Services {
		s.startFirst(ctx, r)
	}
	if err := s.Rules(ctx, r); err != nil {
		return err
	}
	return s.ApplyFiles(ctx, r)
}

// startFirst starts or reloads the units that the rules need. It leaves errors
// to ApplyFiles, which starts them again: at the start of the machine the rules
// have to load in any case.
func (s *System) startFirst(ctx context.Context, r render.Rendered) {
	for _, u := range r.Units {
		if !u.First {
			continue
		}
		changed := false
		for _, file := range u.Files {
			f, full := r.Files[file], s.Root+file
			if old, err := os.ReadFile(full); err == nil && string(old) == f.Content {
				continue
			}
			if err := errors.Join(os.MkdirAll(filepath.Dir(full), 0o755), store.Write(full, []byte(f.Content), f.Mode)); err != nil {
				slog.Warn("cannot write a file ahead of the rules", "file", file, "error", err)
				continue
			}
			changed = true
		}
		if _, err := run(ctx, "", "systemctl", action(u, changed), u.Name); err != nil {
			slog.Warn("cannot start a service ahead of the rules", "unit", u.Name, "error", err)
		}
	}
}

// action is what systemctl does with a unit whose files changed or not.
func action(u render.Unit, changed bool) string {
	switch {
	case !changed:
		return "start"
	case u.Reload:
		return "reload-or-restart"
	}
	return "restart"
}

// ApplyFiles writes the generated files and restarts what uses a changed one.
func (s *System) ApplyFiles(ctx context.Context, r render.Rendered) error {
	stale, err := s.stale(r)
	if err != nil {
		return err
	}
	ch := changes{stale: stale, old: map[string]string{}}
	for file, f := range r.Files {
		full := s.Root + file
		if old, err := os.ReadFile(full); err == nil {
			ch.old[file] = string(old)
			if string(old) == f.Content {
				continue
			}
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := store.Write(full, []byte(f.Content), f.Mode); err != nil {
			return err
		}
		if f.Group != "" && s.Root == "" {
			if err := giveGroup(full, f.Group); err != nil {
				return err
			}
		}
		ch.written = append(ch.written, file)
	}
	for _, file := range stale {
		if old, err := os.ReadFile(s.Root + file); err == nil {
			ch.old[file] = string(old)
		}
		if err := os.Remove(s.Root + file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	var errs []error
	if s.Services || s.Tunnels {
		errs = append(errs, s.removeWireguard(ctx, ch))
	}
	if s.Services {
		errs = append(errs, s.reload(ctx, r, ch.written, stale))
	}
	if s.Services || s.Tunnels {
		for _, f := range appliers {
			errs = append(errs, f(s, ctx, r, ch))
		}
	}
	return errors.Join(errs...)
}

func giveGroup(file, name string) error {
	g, err := user.LookupGroup(name)
	if err != nil {
		return err
	}
	id, err := strconv.Atoi(g.Gid)
	if err != nil {
		return err
	}
	return os.Chown(file, -1, id)
}

// stale lists files we wrote earlier that r no longer has.
func (s *System) stale(r render.Rendered) ([]string, error) {
	var out []string
	for dir, prefix := range map[string]string{render.NetworkDir: render.FilePrefix, render.PeerDir: render.PeerPrefix, render.GeneratedDir: "", render.ChronyDir: render.ChronyPrefix,
		render.IPsecDir: render.IPsecPrefix, path.Dir(render.IPsecCert): render.IPsecPrefix, path.Dir(render.IPsecKey): render.IPsecPrefix, render.IPsecIssuers: render.IPsecPrefix} {
		es, err := os.ReadDir(s.Root + dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for _, e := range es {
			p := dir + "/" + e.Name()
			if _, keep := r.Files[p]; strings.HasPrefix(e.Name(), prefix) && !keep {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func (s *System) reload(ctx context.Context, r render.Rendered, changed, stale []string) error {
	var errs []error
	try := func(name string, args ...string) {
		if _, err := run(ctx, "", name, args...); err != nil {
			errs = append(errs, err)
		}
	}
	network := false
	var recreate []string
	for _, p := range slices.Concat(changed, stale) {
		if !strings.HasPrefix(p, render.NetworkDir) {
			continue
		}
		network = true
		// networkd does not change or remove existing virtual interfaces.
		if name, ok := strings.CutSuffix(strings.TrimPrefix(p, render.NetworkDir+"/"+render.FilePrefix), ".netdev"); ok {
			recreate = append(recreate, name)
		}
	}
	if network {
		if len(recreate) > 0 {
			// The kernel keeps an L2TP tunnel when its interface is deleted.
			if out, err := run(ctx, "", "ip", "l2tp", "show", "session"); err == nil {
				for _, id := range l2tpTunnels(out, recreate) {
					try("ip", "l2tp", "del", "tunnel", "tunnel_id", id)
				}
			}
		}
		errs = append(errs, remove(recreate, Present, func(n string) error {
			_, err := run(ctx, "", "networkctl", "delete", n)
			return err
		}))
		try("networkctl", "reload")
	}
	for _, a := range stops(s.lastUnits(r.Units), r.Units) {
		try("systemctl", a...)
		// pppd ends with an error when it is stopped while connecting. A service
		// that is no longer wanted must not count as broken.
		_, _ = run(ctx, "", "systemctl", "reset-failed", a[len(a)-1])
	}
	for _, u := range r.Units {
		differs := func(f string) bool { return slices.Contains(changed, f) }
		do := action(u, slices.ContainsFunc(u.Files, differs))
		if do == "start" && slices.ContainsFunc(slices.Collect(maps.Keys(u.Reread)), differs) {
			do = "reload-or-restart"
		}
		switch {
		case u.Optional:
			try("systemctl", "--no-block", do, u.Name)
		case do == "restart" && u.Answers.IsValid():
			holding(ctx, u, func() { try("systemctl", do, u.Name) })
		default:
			try("systemctl", do, u.Name)
		}
	}
	if h, err := os.Hostname(); err == nil && h != r.Hostname {
		try("hostnamectl", "set-hostname", r.Hostname)
	}
	if now, err := os.Readlink("/etc/localtime"); err != nil || !strings.HasSuffix(now, "/zoneinfo/"+r.Timezone) {
		// Debian leaves out old names, which only our own schedules know.
		if _, err := os.Stat("/usr/share/zoneinfo/" + r.Timezone); err == nil {
			try("timedatectl", "set-timezone", r.Timezone)
		}
	}
	if now, err := os.ReadFile(keyboardFile); err == nil {
		if want := keyboard(string(now), r.Keyboard); want != string(now) {
			if err := os.WriteFile(keyboardFile, []byte(want), 0o644); err != nil {
				errs = append(errs, err)
			} else {
				// The first makes the key map, for every start. The second loads
				// it, which this service has no right to.
				try("setupcon", "--save-only", "-k")
				try("systemctl", "restart", "keyboard-setup.service")
			}
		}
	}
	for _, k := range []string{"net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile("/proc/sys/"+k, []byte("1"), 0o644); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(append(errs, steerHost(r))...)
}

// remove deletes interfaces. With one, Linux deletes those on top of it, such as
// the VLANs of a bond, so each is only looked for when its turn comes.
func remove(names []string, present func([]string) []string, del func(string) error) error {
	var errs []error
	for _, n := range names {
		if len(present([]string{n})) == 0 {
			continue
		}
		if err := del(n); err != nil && len(present([]string{n})) > 0 {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// l2tpTunnels finds the numbers of the tunnels that carry the interfaces in
// the output of "ip l2tp show session".
func l2tpTunnels(out string, interfaces []string) []string {
	var ids []string
	id := ""
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 5 && f[0] == "Session" && f[2] == "in" {
			id = f[4]
		} else if name, ok := strings.CutPrefix(strings.TrimSpace(l), "interface name: "); ok && slices.Contains(interfaces, name) && id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// stops returns the systemctl commands that end the units of old that are not
// in now. Modules can take long to end, so nothing waits for them.
func stops(old []render.Unit, now []render.Unit) [][]string {
	var out [][]string
	for _, u := range old {
		if slices.ContainsFunc(now, func(n render.Unit) bool { return n.Name == u.Name }) {
			continue
		}
		if u.Optional {
			out = append(out, []string{"--no-block", "stop", u.Name})
		} else {
			out = append(out, []string{"stop", u.Name})
		}
	}
	return out
}

// lastUnits returns the units of the previous call and remembers now. The list
// is gone after a restart of the machine, like the units.
func (s *System) lastUnits(now []render.Unit) []render.Unit {
	const list = "/run/kvguard/units"
	old, _ := os.ReadFile(list)
	if err := errors.Join(os.MkdirAll(filepath.Dir(list), 0o755), store.Write(list, []byte(listUnits(now)), 0o644)); err != nil {
		slog.Warn("cannot remember the running units", "error", err)
	}
	return parseUnits(string(old))
}

// A dash in front marks an optional unit.
func listUnits(us []render.Unit) string {
	var b strings.Builder
	for _, u := range us {
		if u.Optional {
			b.WriteByte('-')
		}
		b.WriteString(u.Name + "\n")
	}
	return b.String()
}

func parseUnits(s string) []render.Unit {
	var out []render.Unit
	for _, n := range strings.Fields(s) {
		name, optional := strings.CutPrefix(n, "-")
		out = append(out, render.Unit{Name: name, Optional: optional})
	}
	return out
}

// Nft runs commands of nft as one transaction.
func Nft(ctx context.Context, script string) error {
	_, err := run(ctx, script, "nft", "-f", "-")
	return err
}
