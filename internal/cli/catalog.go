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

const appUsage = "use: app install <app> [version <version>] [name <name>] [firewall-address | interface <interface>] [address <address>] [from <zone>]... [publish <host name> [certificate <name>] publish-to <zone>...] [set <setting>=<value>]... [accept-terms], app update <name>, app remove <name> [delete-data | keep-data], app delete-data <name>, app keep-data <name>, or app apply <Kubernetes file> [from <zone>]... [interface <bridge>] [certificate <name>] [remove]"

var appCommands = []command{
	{word: "install", help: "Add an app to the draft. See: show app-catalog", args: installArgs},
	{word: "update", help: "Bring an app in the draft to the version of the catalogue", args: installedArg},
	{word: "remove", help: "Take an app out of the draft, with its data or without", args: removeArgs},
	{word: "delete-data", help: "Also delete the data of a container or virtual machine that the draft deletes, once the commit is confirmed", args: goingArg(false)},
	{word: "keep-data", help: "Keep the data after all", args: goingArg(true)},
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
	for _, k := range []string{"containers", "virtualMachines"} {
		list, _ := c.tree()[k].([]any)
		for _, e := range list {
			m := e.(conf.Tree)
			if a, _ := m["app"].(string); a != "" && !strings.Contains(a, "/") {
				out = append(out, Option{fmt.Sprint(m["name"]), a})
			}
		}
	}
	return out
}

func removeArgs(c *CLI, ws []string) []Option {
	if len(ws) == 1 {
		return []Option{{"delete-data", "Delete its volumes and disks for good, once the commit is confirmed"}, {"keep-data", "Keep them as orphaned data"}}
	}
	return installedArg(c, ws)
}

// goingArg offers what the draft deletes, by whether its data goes too.
func goingArg(erased bool) func(*CLI, []string) []Option {
	return func(c *CLI, ws []string) []Option {
		if len(ws) > 0 || c.load(context.Background()) != nil {
			return nil
		}
		var out []Option
		for _, n := range going(*c.draft) {
			if slices.Contains(model.List(c.draft.DeleteData), n) == erased {
				out = append(out, Option{n, ""})
			}
		}
		return out
	}
}

// going lists the containers and virtual machines that the draft deletes.
func going(d api.Draft) []string {
	var out []string
	for _, x := range d.Changes {
		if len(x.Path) == 2 && x.Kind == api.ChangeKindRemoved && (x.Path[0] == "containers" || x.Path[0] == "virtualMachines") {
			out = append(out, x.Path[1])
		}
	}
	for _, n := range model.List(d.DeleteData) {
		if !slices.Contains(out, n) {
			out = append(out, n) // committed, but not confirmed
		}
	}
	return out
}

// newly lists what after deletes and before did not.
func newly(before, after api.Draft) []string {
	old := going(before)
	return slices.DeleteFunc(going(after), func(n string) bool { return slices.Contains(old, n) })
}

// eraseData adds or takes away a name of those whose data goes.
func (c *CLI) eraseData(ctx context.Context, name string, erase bool) error {
	if err := c.load(ctx); err != nil {
		return err
	}
	if !slices.Contains(going(*c.draft), name) {
		return fmt.Errorf("the draft does not delete a container or virtual machine called %s. For what an earlier commit left, use: clear container-data %s", name, name)
	}
	l := slices.DeleteFunc(slices.Clone(model.List(c.draft.DeleteData)), func(n string) bool { return n == name })
	if erase {
		l = append(l, name)
	}
	var d api.Draft
	r, err := c.Client.PutDraft(ctx, api.DraftUpdate{Revision: c.draft.Revision, Config: c.draft.Config, DeleteData: &l})
	if err := read(r, err, &d); err != nil {
		return err
	}
	return errors.Join(c.keep(d), c.sayData(ctx, []string{name}))
}

// sayData tells what happens to the data of names, which were just deleted in the draft.
func (c *CLI) sayData(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	l, err := c.containerData(ctx)
	if err != nil {
		return err
	}
	for _, n := range names {
		var all, used int64
		for _, x := range l {
			if x.Name == n && x.InUse {
				all, used = all+x.Bytes, used+x.UsedBytes
			}
		}
		if all == 0 {
			continue
		}
		if slices.Contains(model.List(c.draft.DeleteData), n) {
			fmt.Fprintf(c.Out, "The data of %s (%s, %s used) is deleted for good once the commit is confirmed. An earlier version then no longer brings it back. To keep it: app keep-data %s\n", n, size(all), size(used), n)
		} else {
			fmt.Fprintf(c.Out, "The data of %s (%s, %s used) stays on this firewall. To delete it too: app delete-data %s\n", n, size(all), size(used), n)
		}
	}
	return nil
}

func dataArg(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	l, _ := c.containerData(context.Background())
	var out []Option
	for _, d := range l {
		if !d.InUse {
			out = append(out, Option{leftName(d), size(d.UsedBytes) + " used"})
		}
	}
	return out
}

// leftName is how the command line calls orphaned data, such as web or web/disk:data.
func leftName(d api.ContainerData) string {
	if d.Part != nil {
		return d.Name + "/" + *d.Part
	}
	return d.Name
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
		fmt.Fprintln(w, "NAME\tTYPE\tSIZE\tUSED\tSTATE")
		for _, d := range l {
			state := "in use"
			if !d.InUse {
				state = "orphaned. Delete it with: clear container-data " + leftName(d)
			}
			kind := "container"
			if d.Machine {
				kind = "virtual machine"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", leftName(d), kind, size(d.Bytes), size(d.UsedBytes), state)
		}
	})
	return nil
}

func (c *CLI) app(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), words(appCommands))
	if err != nil || len(ws) < 2 || op != "install" && op != "apply" && len(ws) != 2 && (op != "remove" || len(ws) != 3) {
		return errors.New(appUsage)
	}
	switch op {
	case "apply":
		return c.apply(ctx, ws[1:])
	case "delete-data", "keep-data":
		return c.eraseData(ctx, ws[1], op == "delete-data")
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
			erase := false
			if len(ws) == 3 {
				w, err := conf.Pick(ws[2], []string{"delete-data", "keep-data"})
				if err != nil {
					return errors.New(appUsage)
				}
				erase = w == "delete-data"
			}
			before := *c.draft
			r, err := c.Client.RemoveInstalledApp(ctx, ws[1], &api.RemoveInstalledAppParams{DeleteData: &erase})
			if err := read(r, err, &d); err != nil {
				return err
			}
			c.along(model.Diff(before.Config, d.Config))
			fmt.Fprintf(c.Out, "%s goes with the next commit\n", ws[1])
			return errors.Join(c.keep(d), c.sayData(ctx, newly(before, d)))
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
