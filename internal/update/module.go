package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// A module, such as intrusion prevention, is a package of its own with its
// container image inside. Its update is a signed file like that of the firewall,
// made for one version of the firewall, and goes into the running system.

func modulePackage(module string) string { return ours + "-" + module }

// installedModules returns the version of the package of each module.
func installedModules() (map[string]string, error) {
	out, err := run("dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${Package} ${Version}\n", ours+"-*")
	all := map[string]string{}
	for l := range strings.Lines(out) {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "ii" {
			all[strings.TrimPrefix(f[1], ours+"-")] = f[2]
		}
	}
	return all, err
}

// suits says why the update of a module cannot be used by a firewall of a version.
func (m Manifest) suits(firewall string) error {
	if m.For != firewall {
		return fmt.Errorf("this update of the module %s is for version %s of Kuvryn Guard, and this is version %s", m.Module, m.For, firewall)
	}
	return nil
}

// InstallModule installs the update of a module in the running system.
func InstallModule(ctx context.Context) error {
	installing(0)
	r, s, err := ready()
	if err != nil {
		return err
	}
	m, err := unpack(moduleFile, func(done, size int64) { installing(int(done * 20 / max(size, 1))) })
	if err != nil {
		return err
	}
	defer os.RemoveAll(packagesDir())
	now, err := versionOf("/")
	if err != nil {
		return err
	}
	if err := m.suits(now); err != nil {
		return err
	}
	have, err := packageVersion("/", m.Install[0])
	if err != nil {
		return fmt.Errorf("the module %s is not on this firewall", m.Module)
	}
	if !newer(m.Version, have) {
		return errors.New("this version of the module is not newer than the one in use")
	}
	p, err := planLive(m)
	if err != nil {
		return err
	}
	if p.restart != "" {
		return fmt.Errorf("the module cannot be updated on its own, because %s. Update the base OS first", p.restart)
	}
	return r.live(ctx, s, m, p)
}
