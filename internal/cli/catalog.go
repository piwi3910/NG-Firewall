package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/compose"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const appUsage = "use: app install <app> [version <version>] [name <name>] [firewall-address | interface <interface>] [address <address>] [from <zone>]... [disk <directory>=<storage profile>]... [publish <host name> [certificate <name>] publish-to <zone>...] [set <setting>=<value>]... [accept-terms], app update <name>, app remove <name> [delete-data | keep-data], app delete-data <name>, app keep-data <name>, app apply <file> or app chart <chart> [repository <address>] [version <version>], both with [name <name>] [values <file>] [from <zone>]... [firewall-address] [interface <bridge>] [certificate <name>]. app apply also takes [remove]"

var appCommands = []command{
	{word: "install", help: "Add an app to the draft. See: show app-catalog", args: installArgs},
	{word: "update", help: "Bring an app in the draft to the version of the catalogue", args: installedArg},
	{word: "remove", help: "Take an app, or what a file or chart made, out of the draft, with its data or without", args: removeArgs},
	{word: "delete-data", help: "Also delete the data of a container or virtual machine that the draft deletes, once the commit is confirmed", args: goingArg(false)},
	{word: "keep-data", help: "Keep the data after all", args: goingArg(true)},
	{word: "apply", help: "Put what a file for Docker Compose or Kubernetes describes in the draft", args: applyArgs},
	{word: "chart", help: "Put what a Helm chart describes in the draft", args: chartArgs},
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
	case "disk":
		l, _ := c.catalog(context.Background())
		var out []Option
		for _, a := range l {
			if a.Name == ws[0] {
				for _, v := range a.Volumes {
					at := v.Path
					if v.Part != nil {
						at = *v.Part + ":" + at
					}
					for _, p := range storageProfiles(c, nil) {
						out = append(out, Option{at + "=" + p.Word, model.Str(v.Title)})
					}
				}
			}
		}
		return out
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
		{"disk", "Directory of the app that goes on a storage profile, such as /downloads=nas. Add :films for a folder that is on the share already, or :100gb for the size on TrueNAS. Can be repeated"},
		{"publish", "Offer its web page under this host name, through the reverse proxy of the firewall"},
		{"certificate", "Certificate to show there. Without it, http without encryption"},
		{"publish-to", "Zone whose devices may open that host name. Can be repeated"},
		{"set", "Setting that the app asks for. Can be repeated"},
		{"accept-terms", "You accept the terms that show app-catalog lists"},
	}
}

// applyOptions are for app apply and app chart.
var applyOptions = []Option{
	{"name", "What to call it here. Its containers begin with this. Without it, the name in the file or of the chart"},
	{"values", "File on the machine where you run this: the variables for Docker Compose, in place of .env, or the values for a chart"},
	{"from", "Zone whose devices may use what it offers. Can be repeated"},
	{"firewall-address", "Offer that at the addresses of the firewall. Without it, each service gets an address of its own"},
	{"interface", "Bridge for its containers. Without it, the network for apps"},
	{"certificate", "Certificate for its ingresses. Without it, the one with their name"},
}

// applyValue completes what follows a word of applyOptions.
func applyValue(c *CLI, word string) ([]Option, bool) {
	switch word {
	case "from":
		return c.names("zones"), true
	case "interface":
		return c.names("interfaces"), true
	case "certificate":
		return c.names("certificates"), true
	case "name":
		return []Option{{"<name>", "Up to 20 small letters, digits and dashes"}}, true
	case "values":
		return []Option{{"<file>", "File on the machine where you run this"}}, true
	case "repository":
		return []Option{{"<address>", "Such as https://grafana.github.io/helm-charts"}}, true
	case "version":
		return []Option{{"<version>", "Version of the chart"}}, true
	}
	return nil, false
}

func applyArgs(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return []Option{{"<file>", "File in YAML, on the machine where you run this"}}
	}
	if l, ok := applyValue(c, ws[len(ws)-1]); ok {
		return l
	}
	return append(slices.Clone(applyOptions), Option{"remove", "Take what the file made out of the draft instead"})
}

func chartArgs(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return []Option{{"<chart>", "Such as oci://registry-1.docker.io/bitnamicharts/redis, its name in a repository, or a .tgz file"}}
	}
	if l, ok := applyValue(c, ws[len(ws)-1]); ok {
		return l
	}
	return append([]Option{{"repository", "Address of the repository that has the chart. Not for oci://"}, {"version", "Version of the chart. Without it, the newest"}}, applyOptions...)
}

// fileText reads a file of the user, which cannot be larger than what the firewall takes.
func (c *CLI) fileText(name string, most int64) ([]byte, error) {
	f, err := c.openFile(name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if int64(len(b)) > most {
		return nil, fmt.Errorf("%s is larger than %s", name, size(most))
	}
	return b, nil
}

const mostText, mostChart = 1000000, 6000000

// beside adds the files that a file for Docker Compose names. They have to be in its
// directory: a file from somebody else could name a key of the user otherwise.
func (c *CLI) beside(q *api.KubernetesFile, at string) error {
	dir := filepath.Dir(at)
	if q.Values == nil {
		if b, err := c.fileText(filepath.Join(dir, ".env"), mostText); err == nil {
			q.Values = model.Ptr(string(b))
			fmt.Fprintln(c.Out, "With the variables in .env")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	top, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	var files []api.NamedFile
	var add func(name string) error
	add = func(name string) error {
		at, err := filepath.EvalSymlinks(filepath.Join(top, name))
		if err != nil {
			return nil // the firewall says that it misses this one
		}
		if in, err := filepath.Rel(top, at); err != nil || !filepath.IsLocal(in) {
			return fmt.Errorf("%s leads to a file outside %s", name, dir)
		}
		f, err := c.openFile(at, os.O_RDONLY)
		if err != nil {
			return err
		}
		i, err := f.Stat()
		if err != nil || !i.Mode().IsDir() && !i.Mode().IsRegular() {
			return errors.Join(err, f.Close())
		}
		if i.IsDir() {
			l, err := f.ReadDir(-1)
			if err := errors.Join(err, f.Close()); err != nil {
				return err
			}
			for _, e := range l {
				if err := add(filepath.Join(name, e.Name())); err != nil {
					return err
				}
			}
			return nil
		}
		if err := f.Close(); err != nil {
			return err
		}
		if len(files) == 200 {
			return errors.New("the file names more than 200 files")
		}
		b, err := c.fileText(at, mostText)
		if err != nil {
			return err
		}
		if !utf8.Valid(b) {
			return fmt.Errorf("%s is not text", name)
		}
		files = append(files, api.NamedFile{Name: filepath.ToSlash(name), Text: string(b)})
		return nil
	}
	wanted, maybe := compose.Wanted(model.Str(q.Text), model.Str(q.Values))
	for _, name := range wanted {
		if name = filepath.Clean(name); filepath.IsLocal(name) {
			if err := add(name); err != nil {
				return err
			}
		}
	}
	// A directory with a few small texts has the configuration of a program. All others
	// have its data, which does not belong in the configuration of a firewall.
	for _, name := range maybe {
		if name = filepath.Clean(name); name == "." || !filepath.IsLocal(name) {
			continue
		}
		before := len(files)
		err := add(name)
		size := 0
		for _, f := range files[before:] {
			size += len(f.Text)
		}
		if err != nil || len(files)-before > 20 || size > 200000 {
			files = files[:before]
		}
	}
	if len(files) > 0 {
		q.Files = &files
		var l []string
		for _, f := range files {
			l = append(l, f.Name)
		}
		fmt.Fprintf(c.Out, "With the files %s\n", strings.Join(l, ", "))
	}
	return nil
}

func (c *CLI) apply(ctx context.Context, ws []string, chart bool) error {
	known := []string{"name", "values", "from", "firewall-address", "interface", "certificate", "remove"}
	if chart {
		known = append(known[:len(known)-1], "repository", "version")
	} else if err := c.files(); err != nil {
		return fmt.Errorf("%w. There, it is at Apps and modules, Containers, Import project", err)
	}
	q, values := api.KubernetesFile{}, ""
	var from []string
	for i := 1; i < len(ws); i++ {
		k, err := conf.Pick(ws[i], known)
		if err != nil {
			return errors.New(appUsage)
		}
		switch k {
		case "remove":
			q.Remove = model.Ptr(true)
			continue
		case "firewall-address":
			q.FirewallAddress = model.Ptr(true)
			continue
		}
		i++
		v := arg(ws, i)
		if v == "" {
			return errors.New(appUsage)
		}
		switch k {
		case "from":
			from = append(from, v)
		case "values":
			values = v
		default:
			*map[string]**string{"name": &q.Name, "interface": &q.Interface, "certificate": &q.Certificate, "repository": &q.Repository, "version": &q.Version}[k] = &v
		}
	}
	if from != nil {
		q.From = &from
	}
	if values != "" {
		b, err := c.fileText(values, mostText)
		if err != nil {
			return err
		}
		q.Values = model.Ptr(string(b))
	}
	switch {
	case !chart:
		b, err := c.fileText(ws[0], mostText)
		if err != nil {
			return err
		}
		if q.Text = model.Ptr(string(b)); !compose.Is(*q.Text) {
			break
		}
		if q.Name == nil && compose.Read(*q.Text, "", nil).Name == "" {
			// Docker takes the name of the directory as well.
			if at, err := filepath.Abs(ws[0]); err == nil {
				q.Name = model.Ptr(strings.Trim(notInName.ReplaceAllString(strings.ToLower(filepath.Base(filepath.Dir(at))), "-"), "-"))
			}
		}
		if err := c.beside(&q, ws[0]); err != nil {
			return err
		}
	case q.Repository == nil && strings.HasSuffix(ws[0], ".tgz") && !strings.Contains(ws[0], "://"):
		b, err := c.fileText(ws[0], mostChart)
		if err != nil {
			return err
		}
		q.Archive = &b
	default:
		q.Chart = &ws[0]
	}
	var a api.KubernetesResult
	r, err := c.Client.ApplyKubernetesFile(ctx, q)
	if err := read(r, err, &a); err != nil {
		return err
	}
	if q.Remove != nil {
		fmt.Fprintln(c.Out, "What the file made goes with the next commit")
	} else {
		fmt.Fprintf(c.Out, "In the draft: %s. Commit it to download and start them\n", strings.Join(a.Containers, ", "))
		if a.Name != nil {
			fmt.Fprintf(c.Out, "To change it, do the same again with the name %s. To take it away: app remove %s\n", *a.Name, *a.Name)
		}
	}
	for _, o := range a.Offered {
		fmt.Fprintf(c.Out, "Reach it at %s\n", o)
	}
	for _, n := range a.Notes {
		fmt.Fprintln(c.Out, n)
	}
	return c.keep(a.Draft)
}

var notInName = regexp.MustCompile(`[^a-z0-9-]+`)

// madeBy finds the name of what a file or chart made in the description of its containers.
var madeBy = regexp.MustCompile(`^From a (?:Docker Compose file|Kubernetes file|Helm chart), pod ([^/]+)/`)

// removableArg also lists what files and charts made.
func removableArg(c *CLI, ws []string) []Option {
	out := installedArg(c, ws)
	if len(ws) > 0 {
		return out
	}
	list, _ := c.tree()["containers"].([]any)
	for _, e := range list {
		m := e.(conf.Tree)
		about, _ := m["description"].(string)
		name := ""
		if m := madeBy.FindStringSubmatch(about); m != nil {
			name = m[1]
		}
		if name != "" && !slices.ContainsFunc(out, func(o Option) bool { return o.Word == name }) {
			out = append(out, Option{name, strings.SplitN(about, ",", 2)[0]})
		}
	}
	return out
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
	return removableArg(c, ws)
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
		for _, v := range a.Volumes {
			s := "can have a database, so keep it on the firewall, or on iSCSI or NVMe/TCP"
			if v.Bulk {
				s = "large files, fit for a network share"
			}
			line("Keeps "+strings.TrimPrefix(model.Str(v.Part)+":"+v.Path, ":"), strings.TrimPrefix(model.Str(v.Title)+", "+s, ", "))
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
	if err != nil || len(ws) < 2 || !slices.Contains([]string{"install", "apply", "chart"}, op) && len(ws) != 2 && (op != "remove" || len(ws) != 3) {
		return errors.New(appUsage)
	}
	switch op {
	case "apply", "chart":
		return c.apply(ctx, ws[1:], op == "chart")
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
	var disks []api.InstallDisk
	for i := 2; i < len(ws); i++ {
		k, err := conf.Pick(ws[i], []string{"version", "name", "firewall-address", "interface", "address", "from", "disk", "publish", "certificate", "publish-to", "set", "accept-terms"})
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
		case "disk":
			d, ok := installDisk(v)
			if !ok {
				return errors.New(appUsage)
			}
			disks = append(disks, d)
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
	if disks != nil {
		q.Disks = &disks
	}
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
