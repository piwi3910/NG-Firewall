package catalog

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/compose"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// A project is what a file for Docker Compose or a Helm chart describes. Everything made
// for it says so, with the project in the place of the namespace.

var projectRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,18}[a-z0-9])?$`)

var errBadName = errors.New("Give it a name of up to 20 small letters, digits and dashes, such as wiki")

// compose reads a file for Docker Compose. Each service becomes a container of its own.
// Those that use the same data or the same network are in one pod, because only there can
// they.
func (k *kube) compose(r api.KubernetesFile) {
	files := map[string]string{}
	for _, f := range model.List(r.Files) {
		files[f.Name] = f.Text
	}
	p := compose.Read(k.text, model.Str(r.Values), files)
	k.problems, k.notes = p.Problems, p.Notes
	if k.project = model.Str(r.Name); k.project == "" {
		k.project = strings.Trim(notInNameRE.ReplaceAllString(strings.ToLower(p.Name), "-"), "-")
	}
	if !projectRE.MatchString(k.project) {
		k.problem("%s", errBadName)
		return
	}
	for _, pod := range k.groups(p.Services) {
		k.composePod(pod)
	}
}

// podOf is the services of one pod, in the order in which they start. The main one is last.
type podOf struct {
	services []compose.Service
	once     map[string]bool
}

// groups sorts services into pods.
func (k *kube) groups(services []compose.Service) []podOf {
	group := map[string]string{} // a service to the first of its pod
	for _, s := range services {
		group[s.Name] = s.Name
	}
	join := func(a, b string) {
		from, to := group[a], group[b]
		for n, g := range group {
			if g == from {
				group[n] = to
			}
		}
	}
	once, data := map[string]bool{}, map[string]string{}
	for _, s := range services {
		if group[s.Network] != "" {
			join(s.Name, s.Network)
		}
		for _, m := range s.Mounts {
			if other, ok := data[m.Source]; ok && group[other] != group[s.Name] {
				k.tell("%s and %s use the same data, so they run in one pod with one address. They cannot both listen on the same port.", other, s.Name)
				join(s.Name, other)
			}
			data[m.Source] = s.Name
		}
		for _, n := range s.After {
			switch {
			case group[n] == "":
				k.problem("%s: the file has no service %s", s.Name, n)
			case once[n]:
				k.tell("%s does not wait for %s, which runs in the pod of another service.", s.Name, n)
			default:
				once[n] = true
				join(n, s.Name)
			}
		}
	}
	var out []podOf
	seen := map[string]bool{}
	for _, s := range services {
		g := group[s.Name]
		if seen[g] {
			continue
		}
		seen[g] = true
		var l []compose.Service
		for _, x := range services {
			if group[x.Name] == g {
				l = append(l, x)
			}
		}
		if len(l) > 1 {
			l = k.sequence(l, once)
		}
		out = append(out, podOf{l, once})
	}
	return out
}

// sequence puts the services of a pod in the order in which they start: each after those
// that it waits for, and the main one at the end.
func (k *kube) sequence(l []compose.Service, once map[string]bool) []compose.Service {
	main := slices.IndexFunc(l, func(s compose.Service) bool { return !once[s.Name] && s.Network == "" && len(s.Ports) > 0 })
	if main < 0 {
		main = slices.IndexFunc(l, func(s compose.Service) bool { return !once[s.Name] && s.Network == "" })
	}
	if main < 0 {
		main = slices.IndexFunc(l, func(s compose.Service) bool { return !once[s.Name] })
	}
	if main < 0 {
		k.problem("%s: the services wait for each other", l[0].Name)
		return l
	}
	last := l[main]
	var out []compose.Service
	state := map[string]int{}
	var add func(s compose.Service)
	add = func(s compose.Service) {
		if state[s.Name] == 1 {
			k.problem("%s: the services wait for each other", s.Name)
		}
		if state[s.Name] != 0 {
			return
		}
		state[s.Name] = 1
		for _, n := range s.After {
			for _, x := range l {
				if x.Name == n {
					add(x)
				}
			}
		}
		state[s.Name] = 2
		if s.Name != last.Name {
			out = append(out, s)
		}
	}
	add(last)
	for _, s := range l {
		add(s)
	}
	return append(out, last)
}

// containerName is the name of the container for a service of the project.
func (k *kube) containerName(service string) string {
	s := strings.Trim(notInNameRE.ReplaceAllString(strings.ToLower(service), "-"), "-")
	if s == k.project {
		return s
	}
	return brief(k.project + "-" + s)
}

func (k *kube) composePod(pod podOf) {
	var companions []api.ContainerCompanion
	main := pod.services[len(pod.services)-1]
	p := kubePod{space: k.project, labels: map[string]string{"pod": main.Name}, ports: map[string]int{}}
	for _, s := range pod.services {
		c := k.composeProgram(s)
		if s.Name == main.Name {
			p.container = container(c)
			continue
		}
		if pod.once[s.Name] {
			c.Once = model.Ptr(true)
		}
		companions = append(companions, c)
	}
	p.container.Name = k.containerName(main.Name)
	p.container.Description = mark(k.from, "pod", k.project, p.container.Name)
	for n, c := range companions {
		if c.Name == p.container.Name || c.Name == model.WaitName {
			companions[n].Name = brief(c.Name + "-too")
		}
	}
	if companions != nil {
		p.container.Companions = &companions
	}
	if slices.ContainsFunc(k.pods, func(x kubePod) bool { return x.container.Name == p.container.Name }) {
		k.problem("%s: two services have this name", main.Name)
	}
	hosts := []api.ContainerHost{}
	for _, s := range pod.services {
		for _, h := range s.Hosts {
			if !slices.ContainsFunc(hosts, func(x api.ContainerHost) bool { return x.Name == h.Name }) {
				hosts = append(hosts, api.ContainerHost{Name: h.Name, Address: h.Address})
			}
		}
		for _, n := range append([]string{s.Name}, s.Names...) {
			p.names = append(p.names, strings.ToLower(n))
		}
		if len(s.Ports) == 0 {
			continue
		}
		x := kubeService{from: k.from, space: k.project, name: k.containerName(s.Name), selector: p.labels, balanced: true}
		for _, q := range s.Ports {
			x.ports = append(x.ports, kubePort{protocol: q.Protocol, port: q.Published, target: q.Target})
		}
		k.services = append(k.services, x)
	}
	if len(hosts) > 0 {
		p.container.Hosts = &hosts
	}
	k.pods = append(k.pods, p)
}

// composeProgram is the program of a service.
func (k *kube) composeProgram(s compose.Service) api.ContainerCompanion {
	out := api.ContainerCompanion{Name: brief(strings.Trim(notInNameRE.ReplaceAllString(strings.ToLower(s.Name), "-"), "-")), Image: s.Image, User: s.User, Group: s.Group, MemoryMb: s.MemoryMb}
	if !model.ContainerName(out.Name) {
		out.Name = brief("x-" + out.Name)
	}
	if len(s.Command) > 0 {
		out.Command = &s.Command
	}
	if len(s.Arguments) > 0 {
		out.Arguments = &s.Arguments
	}
	if s.Directory != "" {
		out.WorkingDirectory = &s.Directory
	}
	if s.ReadOnly {
		out.ReadOnly = &s.ReadOnly
	}
	var env []api.ContainerSetting
	for _, v := range s.Environment {
		env = append(env, api.ContainerSetting{Name: v.Name, Value: v.Value})
	}
	if env != nil {
		out.Environment = &env
	}
	var shared []api.ContainerShare
	for _, m := range s.Mounts {
		d := api.ContainerShare{Path: m.Target, Name: shareName(strings.TrimPrefix(m.Source, "volume "))}
		if m.Directory != "" {
			d.Directory = &m.Directory
		}
		if m.ReadOnly {
			d.ReadOnly = model.Ptr(true)
		}
		shared = append(shared, d)
	}
	if shared != nil {
		out.SharedDirectories = &shared
	}
	var files []api.ContainerFile
	for _, f := range s.Files {
		files = append(files, api.ContainerFile{Path: f.Path, Text: f.Text})
	}
	if files != nil {
		out.Files = &files
	}
	return out
}

// hosts lets the programs of a project find each other by the names of the services. Only
// they know these names, because other projects have a db as well.
func (k *kube) hosts(c *model.Config) {
	l := slices.Clone(model.Containers(*c))
	for _, p := range k.pods {
		k.at[addressOf(*c, p.container.Name)] = true
		for _, n := range p.names {
			if strings.Contains(n, "_") {
				k.tell("Programs cannot find %s by this name, because it has an underscore. Use %s in the settings that name it.", n, strings.ReplaceAll(n, "_", "-"))
			}
		}
	}
	for i, x := range l {
		at := slices.IndexFunc(k.pods, func(p kubePod) bool { return p.container.Name == x.Name })
		if at < 0 {
			continue
		}
		hosts := slices.Clone(model.List(k.pods[at].container.Hosts))
		for _, p := range k.pods {
			for _, n := range p.names {
				n = strings.ReplaceAll(n, "_", "-")
				if model.HostName(n) && !slices.ContainsFunc(hosts, func(h api.ContainerHost) bool { return h.Name == n }) {
					hosts = append(hosts, api.ContainerHost{Name: n, Address: addressOf(*c, p.container.Name)})
				}
			}
		}
		l[i].Hosts = &hosts
	}
	c.Containers = &l
}

// removeProject takes away all that a file or chart made under name, which is the
// namespace for one for Kubernetes.
func removeProject(c *model.Config, name string) error {
	k := &kube{at: map[string]bool{}, all: true}
	seen := map[string]bool{"": true}
	add := func(description *string) {
		owner := ownerOf(description)
		if seen[owner] {
			return
		}
		seen[owner] = true
		switch from, kind, space, n := objectOf(owner); {
		case space != name:
		case kind == "pod":
			k.pods = append(k.pods, kubePod{space: space, container: api.Container{Description: description}})
		case kind == "Service":
			k.services = append(k.services, kubeService{from: from, space: space, name: n})
		case kind == "Ingress":
			k.ingress = append(k.ingress, kubeIngress{from: from, space: space, name: n})
		}
	}
	for _, x := range model.Containers(*c) {
		add(x.Description)
	}
	for _, x := range c.Policies {
		add(x.Description)
	}
	for _, x := range model.List(c.ServerPools) {
		add(x.Description)
	}
	if len(k.pods)+len(k.services)+len(k.ingress) == 0 {
		return ErrNotInstalled
	}
	k.takeAway(c)
	if len(model.Containers(*c)) == 0 {
		c.Containers = nil
	}
	dropEmpty(c)
	return nil
}
