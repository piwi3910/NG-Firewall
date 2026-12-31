package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/conf"
)

const updateUsage = "use: update check, update install [<file> | held] [complete] [restart], update start <version | a | b> or update signatures"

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
		fmt.Fprintln(c.Out, "This firewall was not installed from the NG Firewall image, so it cannot update itself")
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
			if x.Reason != nil && x.State == api.InstalledSystemStateReady {
				state += ", needs a restart: " + *x.Reason
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", strings.ToUpper(name), x.Version, state, stamp(x.Installed))
		}
	})
	if j := s.Job; j != nil {
		if j.Error != nil {
			fmt.Fprintf(c.Out, "\nThe update failed while %s: %s\n", j.Step, *j.Error)
		} else {
			fmt.Fprintf(c.Out, "\nNow %s, %d%%\n", j.Step, j.Percent)
		}
	}
	if l := s.Last; l != nil && l.Undone {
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

func (c *CLI) update(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"check", "install", "start", "signatures"})
	if err != nil {
		return errors.New(updateUsage)
	}
	switch op {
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
		if err := c.files(); err != nil {
			return err
		}
		f, err := os.Open(ws[0])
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
	default:
		return errors.New(updateUsage)
	}
	r, err := c.Client.InstallUpdate(ctx, body)
	if err := read(r, err, nil); err != nil {
		return err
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
	leaf("check", "Look for a newer version of NG Firewall"),
	{word: "install", help: "Install it. Traffic goes on", args: func(*CLI, []string) []Option {
		return []Option{{"<file>", "An update file on this machine. Without it, the newer version found online"}, {"held", "The version with security fixes that your channel leaves out"}, {"complete", "Also newer parts of Debian, which need a restart"}, {"restart", "If it needs a restart, do that when it is installed"}}
	}},
	{word: "start", help: "Restart into another installed version, also to go back", args: (*CLI).otherVersions},
	leaf("signatures", "Download signatures of intrusion prevention"),
}
