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
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const appUsage = "use: app install <app> [version <version>] [name <name>] [firewall-address | interface <interface>] [address <address>] [from <zone>]... [publish <host name> [certificate <name>] publish-to <zone>...] [set <setting>=<value>]... [accept-terms], app update <name>, app remove <name>, or app apply <Kubernetes file> [from <zone>]... [interface <bridge>] [certificate <name>] [remove]"

var appCommands = []command{
	{word: "install", help: "Add an app to the draft. See: show app-catalog", args: installArgs},
	{word: "update", help: "Bring an app in the draft to the version of the catalogue", args: installedArg},
	{word: "remove", help: "Take an app out of the draft. Its data stays", args: installedArg},
	{word: "apply", help: "Put the containers, services and ingresses of a Kubernetes file in the draft", args: applyArgs},
}

func (c *CLI) catalog(ctx context.Context) ([]api.ContainerApp, error) {
	var s []api.ContainerApp
	r, err := c.Client.GetContainerApps(ctx)
	return s, read(r, err, &s)
}

func catalogArg(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	l, _ := c.catalog(context.Background())
	var out []Option
	for _, a := range l {
		out = append(out, Option{a.Name, a.About})
	}
	return out
}

// names lists the entries of a section of the draft, and of the interfaces those
// that can have addresses.
func (c *CLI) names(section string) []Option {
	var out []Option
	list, _ := c.tree()[section].([]any)
	for _, e := range list {
		if m := e.(conf.Tree); section != "interfaces" || m["mode"] != "none" {
			out = append(out, Option{fmt.Sprint(m["name"]), ""})
		}
	}
	return out
}

func installArgs(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return catalogArg(c, ws)
	}
	switch ws[len(ws)-1] {
	case "interface":
		return c.names("interfaces")
	case "from", "publish-to":
		return c.names("zones")
	case "certificate":
		return c.names("certificates")
	case "publish":
		return []Option{{"<host name>", "Name to open it with, such as wifi.example.com"}}
	case "version":
		l, _ := c.catalog(context.Background())
		var out []Option
		for _, a := range l {
			if a.Name == ws[0] {
				for _, v := range a.Versions {
					out = append(out, Option{conf.Quote(v.Version), ""})
				}
			}
		}
		return out
	case "name":
		return []Option{{"<name>", "Name of the container"}}
	case "address":
		return []Option{{"<address>", "Free address in the network of the interface"}}
	case "set":
		l, _ := c.catalog(context.Background())
		var out []Option
		for _, a := range l {
			if a.Name == ws[0] {
				for _, s := range a.Settings {
					out = append(out, Option{s.Name + "=", s.Title})
				}
			}
		}
		return out
	}
	return []Option{
		{"version", "One of the versions that show app-catalog lists. Without it, the newest"},
		{"name", "Name of the container. Without it, the name of the app"},
		{"firewall-address", "Open it at the addresses of the firewall, which forwards the ports of the app. Not for virtual machines"},
		{"interface", "Give it an address in the network of this interface. Without it, a network of its own for apps"},
		{"address", "Address of the app. Without it, a free one"},
		{"from", "Zone whose devices may open it. Can be repeated"},
		{"publish", "Offer its web page under this host name, through the reverse proxy of the firewall"},
		{"certificate", "Certificate to show there. Without it, http without encryption"},
		{"publish-to", "Zone whose devices may open that host name. Can be repeated"},
		{"set", "Setting that the app asks for. Can be repeated"},
		{"accept-terms", "You accept the terms that show app-catalog lists"},
	}
}

func applyArgs(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return []Option{{"<file>", "File in YAML, on the machine where you run this"}}
	}
	switch ws[len(ws)-1] {
	case "from":
		return c.names("zones")
	case "interface":
		return c.names("interfaces")
	case "certificate":
		return c.names("certificates")
	}
	return []Option{
		{"from", "Zone whose devices may use its services of the type LoadBalancer and its ingresses. Can be repeated"},
		{"interface", "Bridge for its containers. Without it, the network for apps"},
		{"certificate", "Certificate for its ingresses. Without it, the one with their name"},
		{"remove", "Take what the file made out of the draft instead"},
	}
}

func (c *CLI) apply(ctx context.Context, ws []string) error {
	if err := c.files(); err != nil {
		return fmt.Errorf("%w. In the web interface, paste it at Services, Containers, Kubernetes file", err)
	}
	q := api.KubernetesFile{}
	var from []string
	for i := 1; i < len(ws); i++ {
		k, err := conf.Pick(ws[i], []string{"from", "interface", "certificate", "remove"})
		if err != nil {
			return errors.New(appUsage)
		}
		if k == "remove" {
			yes := true
			q.Remove = &yes
			continue
		}
		i++
		v := arg(ws, i)
		switch {
		case v == "":
			return errors.New(appUsage)
		case k == "from":
			from = append(from, v)
		case k == "interface":
			q.Interface = &v
		default:
			q.Certificate = &v
		}
	}
	if from != nil {
		q.From = &from
	}
	f, err := c.openFile(ws[0], os.O_RDONLY)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(f)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	q.Text = string(b)
	var a api.KubernetesResult
	r, err := c.Client.ApplyKubernetesFile(ctx, q)
	if err := read(r, err, &a); err != nil {
		return err
	}
	if q.Remove != nil {
		fmt.Fprintln(c.Out, "What the file made goes with the next commit")
	} else {
		fmt.Fprintf(c.Out, "In the draft: %s. Commit it to download and start them\n", strings.Join(a.Containers, ", "))
	}
	for _, o := range a.Offered {
		fmt.Fprintf(c.Out, "Reach it at %s\n", o)
	}
	for _, n := range a.Notes {
		fmt.Fprintln(c.Out, n)
	}
	return c.keep(a.Draft)
}

func installedArg(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	list, _ := c.tree()["containers"].([]any)
	for _, e := range list {
		m := e.(conf.Tree)
		if a, _ := m["app"].(string); a != "" && !strings.Contains(a, "/") {
			out = append(out, Option{fmt.Sprint(m["name"]), a})
		}
	}
	return out
}

func dataArg(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	l, _ := c.containerData(context.Background())
	var out []Option
	for _, d := range l {
		if !d.InUse {
			out = append(out, Option{d.Name, size(d.Bytes)})
		}
	}
	return out
}

func appKind(a api.ContainerApp) string {
	if a.Machine {
		return "virtual machine"
	}
	return "container"
}

func (c *CLI) showCatalog(ctx context.Context, name string) error {
	l, err := c.catalog(ctx)
	if err != nil {
		return err
	}
	if name == "" {
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "APP\tTYPE\tVERSION\tMEMORY UP TO\tDESCRIPTION")
			for _, a := range l {
				about := a.About
				if a.Problem != nil {
					about = "Not on this firewall: " + *a.Problem
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%d MB\t%s\n", a.Name, appKind(a), a.Version, a.MemoryMb, about)
			}
		})
		var s api.AppCatalogStatus
		r, err := c.Client.GetAppCatalogStatus(ctx)
		if err := read(r, err, &s); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "\nCatalogue of %s. The firewall fetches a newer one by itself, or now with: update check\n", stamp(s.Built))
		if s.Error != nil {
			fmt.Fprintf(c.Out, "Looking for a newer one did not work: %s\n", *s.Error)
		}
		if len(s.LeftOut) > 0 {
			fmt.Fprintf(c.Out, "These apps need a newer version of the firewall: %s\n", strings.Join(s.LeftOut, ", "))
		}
		return nil
	}
	i := slices.IndexFunc(l, func(a api.ContainerApp) bool { return a.Name == name })
	if i < 0 {
		return fmt.Errorf("there is no app %q in the catalogue", name)
	}
	a := l[i]
	c.table(func(w io.Writer) {
		line := func(k, v string) { fmt.Fprintf(w, "%s\t%s\n", k, v) }
		line("App", a.Title+" "+a.Version)
		line("Type", appKind(a))
		line("About", a.About)
		for i, v := range a.Versions {
			s := v.Version
			if v.Notes != nil {
				s += ", new in it: " + *v.Notes
			}
			if v.Tested != nil {
				s += ", tried with " + *v.Tested
			}
			if i == 0 {
				s += " (usual)"
			}
			line("Version", s)
		}
		line("Website", a.Website)
		if a.Docs != nil {
			line("Documentation", *a.Docs)
		}
		if a.Code != nil {
			line("Source code", *a.Code)
		}
		line("License", a.License)
		line("Image", a.Source)
		line("Memory", fmt.Sprintf("up to %d MB", a.MemoryMb))
		line("Ports", strings.Join(a.Ports, ", "))
		for _, t := range a.Terms {
			line("Terms to accept", t.Title+", "+t.Url)
		}
		for _, s := range a.Settings {
			need := "optional"
			if s.Required {
				need = "required"
			}
			line("Setting "+s.Name, s.Title+", "+need)
		}
		if a.Problem != nil {
			line("Problem", *a.Problem)
		}
		if a.Warning != nil {
			line("Warning", *a.Warning)
		}
		line("Afterwards", a.After)
	})
	return nil
}

func (c *CLI) containerData(ctx context.Context) ([]api.ContainerData, error) {
	var s []api.ContainerData
	r, err := c.Client.GetContainerData(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showContainerData(ctx context.Context) error {
	l, err := c.containerData(ctx)
	if err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CONTAINER\tSIZE\tSTATE")
		for _, d := range l {
			state := "in use"
			if !d.InUse {
				state = "left behind. Delete it with: clear container-data " + d.Name
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", d.Name, size(d.Bytes), state)
		}
	})
	return nil
}

func (c *CLI) app(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), words(appCommands))
	if err != nil || len(ws) < 2 || op != "install" && op != "apply" && len(ws) != 2 {
		return errors.New(appUsage)
	}
	switch op {
	case "apply":
		return c.apply(ctx, ws[1:])
	case "update", "remove":
		var d api.Draft
		if op == "update" {
			r, err := c.Client.UpdateInstalledApp(ctx, ws[1])
			if err := read(r, err, &d); err != nil {
				return err
			}
		} else {
			if err := c.load(ctx); err != nil {
				return err
			}
			before := c.draft.Config
			r, err := c.Client.RemoveInstalledApp(ctx, ws[1])
			if err := read(r, err, &d); err != nil {
				return err
			}
			c.along(model.Diff(before, d.Config))
			fmt.Fprintf(c.Out, "%s goes with the next commit. Its data stays. See: show container-data\n", ws[1])
		}
		return c.keep(d)
	}
	var q api.InstallRequest
	var from []string
	var settings []api.ContainerSetting
	var publish api.PublishRequest
	for i := 2; i < len(ws); i++ {
		k, err := conf.Pick(ws[i], []string{"version", "name", "firewall-address", "interface", "address", "from", "publish", "certificate", "publish-to", "set", "accept-terms"})
		if err != nil {
			return errors.New(appUsage)
		}
		if k == "accept-terms" {
			yes := true
			q.AcceptTerms = &yes
			continue
		}
		if k == "firewall-address" {
			yes := true
			q.FirewallAddress = &yes
			continue
		}
		i++
		v := arg(ws, i)
		if v == "" {
			return errors.New(appUsage)
		}
		switch k {
		case "version":
			q.Version = &v
		case "name":
			q.Name = &v
		case "interface":
			q.Interface = &v
		case "address":
			q.Address = &v
		case "from":
			from = append(from, v)
		case "publish":
			publish.HostName = v
		case "certificate":
			publish.Certificate = &v
		case "publish-to":
			publish.From = append(publish.From, v)
		case "set":
			name, value, ok := strings.Cut(v, "=")
			if !ok {
				return errors.New(appUsage)
			}
			settings = append(settings, api.ContainerSetting{Name: name, Value: value})
		}
	}
	q.From, q.Settings = &from, &settings
	if publish.HostName != "" {
		if publish.From == nil {
			publish.From = from
		}
		q.Publish = &publish
	} else if publish.Certificate != nil || publish.From != nil {
		return errors.New(appUsage)
	}
	var a api.InstalledApp
	r, err := c.Client.InstallContainerApp(ctx, ws[1], q)
	if err := read(r, err, &a); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%s is in the draft, with the address %s. Commit it to download and start it\n", a.Name, a.Address)
	if a.Web != nil {
		fmt.Fprintf(c.Out, "Open it at %s\n", *a.Web)
	}
	for _, n := range a.Notes {
		fmt.Fprintln(c.Out, n)
	}
	return c.keep(a.Draft)
}
