package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

const updateUsage = "use: update check, update install [<file> | held | base-os | module <name> | container <name>] [complete] [restart], update start <version | a | b>, update synchronize, update signatures, update app-catalog or update dns-list <list>"

func (c *CLI) updates(ctx context.Context) (api.UpdateStatus, error) {
	var s api.UpdateStatus
	r, err := c.Client.GetUpdates(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showUpdates(ctx context.Context) error {
	s, err := c.updates(ctx)
	if err != nil {
		return err
	}
	c.printUpdates(s)
	return nil
}

func (c *CLI) printUpdates(s api.UpdateStatus) {
	if !s.Supported {
		fmt.Fprintln(c.Out, "This firewall was not installed from the Kuvryn Guard image, so it cannot update itself")
		return
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "PARTITION\tVERSION\tSTATE\tINSTALLED")
		for _, name := range []string{"a", "b"} {
			i := slices.IndexFunc(s.Systems, func(x api.InstalledSystem) bool { return x.Name == name })
			if i < 0 {
				fmt.Fprintf(w, "%s\t-\tempty\t-\n", strings.ToUpper(name))
				continue
			}
			x := s.Systems[i]
			state := string(x.State)
			if x.State == api.InstalledSystemStatePrevious && slices.ContainsFunc(s.Systems, func(y api.InstalledSystem) bool { return y.Name != x.Name && y.Version == x.Version }) {
				state = "standby"
			}
			if x.Reason != nil && x.State == api.InstalledSystemStateReady {
				state += ", needs a restart: " + *x.Reason
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", strings.ToUpper(name), x.Version, state, stamp(x.Installed))
		}
	})
	if j := s.Job; j != nil {
		if j.Error != nil && j.Step == api.UpdateStatusJobStepSynchronizing {
			fmt.Fprintf(c.Out, "\nThe other partition was not synchronized: %s\n", *j.Error)
		} else if j.Error != nil {
			fmt.Fprintf(c.Out, "\nThe update failed while %s: %s\n", j.Step, *j.Error)
		} else {
			fmt.Fprintf(c.Out, "\nNow %s, %d%%\n", j.Step, j.Percent)
		}
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "PART\tINSTALLED\tNEWER\tINSTALL IT WITH")
		for _, p := range s.Parts {
			newer, how := "-", ""
			short := func(s string) string {
				if p.Kind == api.UpdatePartKindContainer {
					s, _, _ = strings.Cut(s, "@")
				}
				return s
			}
			switch {
			case p.Newer != nil:
				newer, how = short(*p.Newer), installWith(p)
				if newer == short(p.Version) {
					newer = "same version, newer image"
				}
				if p.Security != nil && *p.Security {
					newer += ", with security fixes"
				}
				if p.Restart != nil {
					newer += ", needs a restart"
				}
			case p.Ready != nil:
				newer = *p.Ready + ", waits for a restart"
			case p.Error != nil:
				newer = "unknown: " + *p.Error
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", partName(p), short(p.Version), newer, how)
		}
	})
	if s.Checking != nil && *s.Checking {
		fmt.Fprintln(c.Out, "\nStill looking for newer versions")
	}
	if l := s.Last; l != nil && l.Undone && l.Module != nil {
		fmt.Fprintf(c.Out, "\nThe update of the module %s did not work on %s, so the version before is back. %s\n", *l.Module, stamp(l.Time), or(l.Reason, ""))
	} else if l != nil && l.Undone && l.BaseOs != nil {
		fmt.Fprintf(c.Out, "\nThe newer parts of Debian did not work on %s, so those from before are back. %s\n", stamp(l.Time), or(l.Reason, ""))
	} else if l != nil && l.Undone {
		fmt.Fprintf(c.Out, "\nVersion %s did not work on %s, so version %s is back. %s\n", l.Version, stamp(l.Time), l.From, or(l.Reason, ""))
	}
	for from, f := range map[string]*api.UpdateFile{"online": s.Online, "uploaded": s.Uploaded} {
		if f != nil && f.Newer && (s.Job == nil || s.Job.Error != nil) {
			fixes := ""
			if f.Security != nil && *f.Security {
				fixes = ", with security fixes"
			}
			fmt.Fprintf(c.Out, "\nVersion %s is available (%s, %s%s). Install it with: update install\n", f.Version, from, size(f.Size), fixes)
			if f.Notes != nil {
				fmt.Fprintln(c.Out, *f.Notes)
			}
		}
	}
	if w := s.Waiting; w != nil {
		fmt.Fprintf(c.Out, "\nNewer parts of Debian wait for a restart since %s: %s\nInstall them with: update install complete\n", stamp(w.Since), strings.Join(w.Packages, " "))
	}
	if f := s.Held; f != nil && f.Newer {
		fmt.Fprintf(c.Out, "\nVersion %s has security fixes, but your channel leaves it out. Install it anyway with: update install held\n", f.Version)
	}
	if s.NextCheck != nil {
		fmt.Fprintf(c.Out, "\nLooks for a newer version at %s\n", stamp(*s.NextCheck))
	}
	if s.NextInstall != nil {
		fmt.Fprintf(c.Out, "\nInstalls a newer version by itself at %s\n", stamp(*s.NextInstall))
	}
	if s.CheckError != nil {
		fmt.Fprintf(c.Out, "\nLooking for a newer version did not work: %s\n", *s.CheckError)
	}
}

// partName is what a person types for a part.
func partName(p api.UpdatePart) string {
	switch p.Kind {
	case api.UpdatePartKindModule, api.UpdatePartKindContainer:
		return string(p.Kind) + " " + p.Name
	}
	return p.Name
}

func installWith(p api.UpdatePart) string {
	if p.Kind == api.UpdatePartKindFirewall {
		return "update install"
	}
	return "update install " + partName(p)
}

func (c *CLI) update(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"check", "install", "start", "synchronize", "signatures", "app-catalog", "dns-list"})
	if err != nil {
		return errors.New(updateUsage)
	}
	switch op {
	case "app-catalog":
		return c.updateAppCatalog(ctx)
	case "dns-list":
		return c.updateDnsList(ctx, arg(ws, 1))
	case "signatures":
		r, err := c.Client.UpdateSignatures(ctx)
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The download has started. See the result with: show ips")
	case "check":
		var s api.UpdateStatus
		r, err := c.Client.CheckUpdates(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		c.printUpdates(s)
	case "install":
		return c.installUpdate(ctx, ws[1:])
	case "start":
		return c.startSystem(ctx, arg(ws, 1))
	case "synchronize":
		return c.synchronizeSystem(ctx)
	}
	return nil
}

func (c *CLI) installUpdate(ctx context.Context, ws []string) error {
	last := func(word string) bool {
		if len(ws) == 0 || ws[len(ws)-1] != word {
			return false
		}
		ws = ws[:len(ws)-1]
		return true
	}
	restart := last("restart")
	complete := last("complete")
	body := api.InstallUpdateJSONRequestBody{Restart: &restart, Complete: &complete}
	switch len(ws) {
	case 0:
		s, err := c.updates(ctx)
		if err != nil {
			return err
		}
		switch {
		case s.Online != nil && s.Online.Newer:
			body.Source = api.InstallUpdateJSONBodySourceOnline
		case s.Uploaded != nil && s.Uploaded.Newer:
			body.Source = api.InstallUpdateJSONBodySourceUploaded
		case complete && s.Waiting == nil:
			// Since Debian itself is asked, this is another way to say it.
			body.Source = api.InstallUpdateJSONBodySourceBaseOs
		case s.Waiting != nil && complete:
			body.Source = api.InstallUpdateJSONBodySourceUploaded
		default:
			return errors.New("there is no newer version. Look for one with update check, or name a file")
		}
	case 1:
		if ws[0] == "held" {
			body.Source = api.InstallUpdateJSONBodySourceHeld
			break
		}
		if ws[0] == "base-os" {
			body.Source, complete = api.InstallUpdateJSONBodySourceBaseOs, true
			break
		}
		if err := c.files(); err != nil {
			return err
		}
		f, err := c.openFile(ws[0], os.O_RDONLY)
		if err != nil {
			return err
		}
		defer f.Close()
		var u api.UpdateFile
		r, err := c.Client.UploadUpdateWithBody(ctx, "application/octet-stream", f)
		if err := read(r, err, &u); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "This is version %s\n", u.Version)
		body.Source = api.InstallUpdateJSONBodySourceUploaded
		if u.Module != nil {
			body.Source, body.Name = api.InstallUpdateJSONBodySourceModule, u.Module
		}
	case 2:
		if ws[0] == "container" {
			r, err := c.Client.UpdateContainer(ctx, ws[1])
			if err := read(r, err, nil); err != nil {
				return err
			}
			fmt.Fprintln(c.Out, "The newer image is in the draft. The container starts from it after: commit")
			return nil
		}
		if ws[0] != "module" {
			return errors.New(updateUsage)
		}
		body.Source, body.Name = api.InstallUpdateJSONBodySourceModule, &ws[1]
	default:
		return errors.New(updateUsage)
	}
	r, err := c.Client.InstallUpdate(ctx, body)
	if err := read(r, err, nil); err != nil {
		return err
	}
	if body.Name != nil {
		fmt.Fprintln(c.Out, "The module is being updated. Traffic goes on. Follow it with: show updates")
		return nil
	}
	next := "If it needs a restart, do that afterwards with: update start <version>"
	if complete {
		next = "Afterwards, restart into it with: update start <a | b>"
	}
	if restart {
		next = "If it needs a restart, the firewall does that when it is installed"
	}
	fmt.Fprintln(c.Out, "The new version is being installed. Traffic goes on. Follow it with: show updates\n"+next)
	return nil
}

func (c *CLI) startSystem(ctx context.Context, version string) error {
	s, err := c.updates(ctx)
	if err != nil {
		return err
	}
	for _, x := range s.Systems {
		// Both can have the same version, with other parts of Debian.
		if x.Version == version && x.State == api.InstalledSystemStateRunning {
			continue
		}
		if x.Version != version && !strings.EqualFold(x.Name, version) {
			continue
		}
		r, err := c.Client.StartSystem(ctx, api.StartSystemJSONRequestBody{System: x.Name})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "The firewall restarts into version %s on partition %s. If that does not work, this version returns by itself\n", x.Version, strings.ToUpper(x.Name))
		return nil
	}
	return errors.New("name an installed version or its partition from show updates")
}

func (c *CLI) synchronizeSystem(ctx context.Context) error {
	s, err := c.updates(ctx)
	if err != nil {
		return err
	}
	r, err := c.Client.SynchronizeSystem(ctx)
	if err := read(r, err, nil); err != nil {
		return err
	}
	var running, other api.InstalledSystem
	for _, x := range s.Systems {
		if x.State == api.InstalledSystemStateRunning {
			running = x
		} else {
			other = x
		}
	}
	fmt.Fprintf(c.Out, "Version %s is being copied to the other partition. Traffic goes on. Follow it with: show updates\n", running.Version)
	if other.Version != "" && other.Version != running.Version {
		fmt.Fprintf(c.Out, "Version %s on partition %s is replaced, so you can no longer go back to it\n", other.Version, strings.ToUpper(other.Name))
	}
	return nil
}

// otherVersions offers what update start accepts.
func (c *CLI) otherVersions(ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	s, _ := c.updates(context.Background())
	out := []Option{}
	for _, x := range s.Systems {
		if x.State != api.InstalledSystemStateRunning && x.State != api.InstalledSystemStateTrial {
			out = append(out, Option{x.Version, string(x.State) + ", on partition " + strings.ToUpper(x.Name)}, Option{x.Name, "Version " + x.Version})
		}
	}
	return out
}

var updateCommands = []command{
	leaf("check", "Look for newer versions of the firewall, Debian, modules and containers"),
	{word: "install", help: "Install it. Traffic goes on", args: func(*CLI, []string) []Option {
		return []Option{{"<file>", "An update file on this machine. Without it, the newer version found online"}, {"base-os", "Newer parts of Debian, on the other partition"}, {"module", "A module, by its name"}, {"container", "A newer image for a container, in the draft"}, {"held", "The version with security fixes that your channel leaves out"}, {"complete", "Also newer parts of Debian, which need a restart"}, {"restart", "If it needs a restart, do that when it is installed"}}
	}},
	{word: "start", help: "Restart into another installed version, also to go back", args: (*CLI).otherVersions},
	leaf("synchronize", "Copy the running version to the other partition, which replaces the version there"),
	leaf("signatures", "Download signatures of intrusion prevention"),
	leaf("app-catalog", "Fetch the newest app catalogue now"),
	{word: "dns-list", help: "Download a list of the DNS filter now", args: func(*CLI, []string) []Option {
		return []Option{{"<list>", "From show dns-lists"}}
	}},
}
