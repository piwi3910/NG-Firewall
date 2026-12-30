// Package system puts rendered configuration in force on the machine.
package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/render"
	"github.com/piwi3910/NG-Firewall/internal/store"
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
	dir, err := os.MkdirTemp("", "ngfw-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	conf := filepath.Join(dir, "dnsmasq.conf")
	if err := os.WriteFile(conf, []byte(r.Files[render.DnsmasqFile].Content), 0o600); err != nil {
		return err
	}
	if _, err := run(ctx, "", "dnsmasq", "--test", "--conf-file="+conf); err != nil {
		return err
	}
	for n, svc := range r.Services {
		if len(svc.Check) == 0 {
			continue
		}
		if _, err := exec.LookPath(svc.Check[0]); err != nil {
			return fmt.Errorf("%s is not installed", svc.Check[0])
		}
		copied := filepath.Join(dir, fmt.Sprint(n))
		if err := os.WriteFile(copied, []byte(r.Files[svc.Files[0]].Content), 0o600); err != nil {
			return err
		}
		if _, err := run(ctx, "", svc.Check[0], append(slices.Clone(svc.Check[1:]), copied)...); err != nil {
			return err
		}
	}
	return nil
}

// Rules loads only the firewall rules. It is safe to call before the network
// is up.
func (s *System) Rules(ctx context.Context, r render.Rendered) error {
	_, err := run(ctx, s.ruleset(r), "nft", "-f", "-")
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

// Apply puts r in force. Rules come first, so a new interface or service is
// never reachable without them.
func (s *System) Apply(ctx context.Context, r render.Rendered) error {
	if err := s.Rules(ctx, r); err != nil {
		return err
	}
	return s.ApplyFiles(ctx, r)
}

// ApplyFiles writes the generated files and restarts what uses a changed one.
func (s *System) ApplyFiles(ctx context.Context, r render.Rendered) error {
	stale, err := s.stale(r)
	if err != nil {
		return err
	}
	var changed []string
	for path, f := range r.Files {
		full := s.Root + path
		if old, err := os.ReadFile(full); err == nil && string(old) == f.Content {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := store.Write(full, []byte(f.Content), f.Mode); err != nil {
			return err
		}
		changed = append(changed, path)
	}
	for _, path := range stale {
		if err := os.Remove(s.Root + path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if !s.Services {
		return nil
	}
	return s.reload(ctx, r, changed, stale)
}

// stale lists files we wrote earlier that r no longer has.
func (s *System) stale(r render.Rendered) ([]string, error) {
	var out []string
	for dir, prefix := range map[string]string{render.NetworkDir: render.FilePrefix, render.PeerDir: render.PeerPrefix} {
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
	peer := render.PeerDir + "/" + render.PeerPrefix
	for _, p := range stale {
		if name, ok := strings.CutPrefix(p, peer); ok {
			try("systemctl", "stop", "ngfw-pppoe@"+name+".service")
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
		for _, n := range Present(recreate) {
			try("networkctl", "delete", n)
		}
		try("networkctl", "reload")
	}
	for _, n := range r.PPPoE {
		if slices.Contains(changed, peer+n) {
			try("systemctl", "restart", "ngfw-pppoe@"+n+".service")
		} else {
			try("systemctl", "start", "ngfw-pppoe@"+n+".service")
		}
	}
	for file, unit := range map[string]string{render.DnsmasqFile: "ngfw-dnsmasq.service", render.ChronyFile: "chrony.service"} {
		if slices.Contains(changed, file) {
			try("systemctl", "restart", unit)
		} else {
			try("systemctl", "start", unit)
		}
	}
	wanted := map[string]bool{}
	for _, svc := range r.Services {
		wanted[svc.Unit] = true
		if slices.ContainsFunc(svc.Files, func(f string) bool { return slices.Contains(changed, f) }) {
			try("systemctl", "restart", svc.Unit)
		} else {
			try("systemctl", "start", svc.Unit)
		}
	}
	for _, unit := range render.OptionalServices {
		if !wanted[unit] {
			try("systemctl", "stop", unit)
		}
	}
	if h, err := os.Hostname(); err == nil && h != r.Hostname {
		try("hostnamectl", "set-hostname", r.Hostname)
	}
	for _, k := range []string{"net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile("/proc/sys/"+k, []byte("1"), 0o644); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(append(errs, steerHost(r))...)
}
