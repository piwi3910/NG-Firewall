// Package compose reads files for Docker Compose. It knows nothing of the firewall: what has
// no counterpart there is a problem, and what only works in another way is a note.
package compose

import (
	"cmp"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type object = map[string]any

// Project is what a file describes.
type Project struct {
	Name     string // empty when the file does not say
	Services []Service
	Problems []string
	Notes    []string
}

// Service is one program of a project.
type Service struct {
	Name        string
	Names       []string // what others call it, besides Name
	Image       string
	Command     []string // in place of the entrypoint of the image
	Arguments   []string
	Directory   string
	Environment []Variable
	User, Group *int
	ReadOnly    bool
	MemoryMb    *int
	Ports       []Port
	Mounts      []Mount
	Files       []File
	Hosts       []Host
	// Network is the service whose network this one uses.
	Network string
	// After lists the services that have to do their work and end before this one starts.
	After []string
}

// Variable is one of the environment.
type Variable struct{ Name, Value string }

// Port is offered to other devices.
type Port struct {
	Protocol  string
	Published int
	Target    int
}

// Mount is a directory with data. Those with the same Source have the same.
type Mount struct {
	Source    string
	Target    string
	Directory string // only this one of it
	ReadOnly  bool
}

// File is one that a program reads.
type File struct{ Path, Text string }

// Host is a name for an address outside the project.
type Host struct{ Name, Address string }

// maxPorts keeps a range of ports from becoming thousands of policies.
const maxPorts = 32

type reader struct {
	Project
	values map[string]string
	files  map[string]string
	wanted []string    // files that it asked for
	maybe  []string    // directories that programs also write to
	links  [][2]string // a service and one more name for it
	top    object
}

func (r *reader) problem(format string, a ...any) { once(&r.Problems, fmt.Sprintf(format, a...)) }
func (r *reader) tell(format string, a ...any)    { once(&r.Notes, fmt.Sprintf(format, a...)) }

func once(l *[]string, s string) {
	if !slices.Contains(*l, s) {
		*l = append(*l, s)
	}
}

// Is reports whether text is a file for Docker Compose.
func Is(text string) bool {
	var o object
	return yaml.Unmarshal([]byte(text), &o) == nil && o["services"] != nil && o["kind"] == nil
}

// Read reads text. values is a file such as .env, and files has those that text can name.
func Read(text, values string, files map[string]string) Project {
	r := read(text, values, files)
	return r.Project
}

// Wanted lists the files that text names, as it names them. They are beside it.
// In those of maybe, programs can also keep their data.
func Wanted(text, values string) (wanted, maybe []string) {
	r := read(text, values, nil)
	return r.wanted, r.maybe
}

func read(text, values string, files map[string]string) *reader {
	r := &reader{values: map[string]string{}, files: map[string]string{}}
	for n, s := range files {
		r.files[path.Clean(n)] = s
	}
	for _, v := range r.variables(values, ".env") {
		r.values[v.Name] = v.Value
	}
	if err := yaml.Unmarshal([]byte(text), &r.top); err != nil {
		r.problem("This is no file for Docker Compose: %s", strings.TrimPrefix(err.Error(), "yaml: "))
		return r
	}
	r.top, _ = r.fill(r.top).(object)
	for n, v := range r.top {
		switch {
		case n == "include" && v != nil:
			r.problem("include is not possible. Put everything in one file")
		case strings.HasPrefix(n, "x-"), slices.Contains([]string{"version", "name", "services", "networks", "volumes", "configs", "secrets", "include"}, n):
		default:
			r.problem("%s is not possible on this firewall", n)
		}
	}
	r.Name = text1(r.top["name"])
	for _, n := range keys(part(r.top, "networks")) {
		if yes(part(part(r.top, "networks"), n)["internal"]) {
			r.tell("The network %s is not kept from the internet. The zone of the bridge and its policies decide that.", n)
		}
	}
	services := part(r.top, "services")
	if len(services) == 0 {
		r.problem("The file has no services")
	}
	left := map[string]bool{}
	for _, n := range keys(services) {
		o, _ := services[n].(object)
		if o == nil {
			r.problem("%s has no image", n)
			continue
		}
		if p := strs(o["profiles"]); len(p) > 0 {
			r.tell("%s is left out, because it only belongs to the profile %s.", n, strings.Join(p, ", "))
			left[n] = true
			continue
		}
		r.Services = append(r.Services, r.service(n, o))
	}
	for _, l := range r.links {
		for i, s := range r.Services {
			if s.Name == l[0] {
				once(&r.Services[i].Names, l[1])
			}
		}
	}
	for i, s := range r.Services {
		if s.Network != "" && !slices.ContainsFunc(r.Services, func(x Service) bool { return x.Name == s.Network }) {
			r.problem("%s uses the network of %s, which is not there", s.Name, s.Network)
		}
		r.Services[i].After = slices.DeleteFunc(s.After, func(n string) bool { return left[n] })
	}
	slices.Sort(r.Problems)
	return r
}

// known are the settings of a service that read looks at, or that change nothing that
// somebody would miss.
var known = strings.Fields(`image build command entrypoint environment env_file ports expose volumes volumes_from tmpfs
	depends_on restart container_name hostname domainname user working_dir read_only mem_limit memswap_limit mem_reservation mem_swappiness cpus cpu_shares
	cpu_quota cpu_period cpuset cpu_count cpu_percent deploy scale labels label_file annotations logging networks network_mode links external_links
	extra_hosts healthcheck stop_grace_period stop_signal init pull_policy platform privileged cap_add cap_drop security_opt devices device_cgroup_rules
	gpus ipc pid uts userns_mode cgroup cgroup_parent sysctls ulimits shm_size configs secrets extends profiles stdin_open tty dns dns_search dns_opt
	mac_address oom_kill_disable oom_score_adj pids_limit storage_opt runtime isolation attach develop group_add post_start pre_stop provider models
	blkio_config credential_spec cpu_rt_runtime cpu_rt_period`)

// usual are the capabilities that every container here has.
var usual = strings.Fields("CHOWN DAC_OVERRIDE FSETID FOWNER MKNOD SETGID SETUID SETFCAP SETPCAP NET_BIND_SERVICE SYS_CHROOT KILL AUDIT_WRITE")

func (r *reader) service(name string, o object) Service {
	s := Service{Name: name, Image: text1(o["image"]), Directory: text1(o["working_dir"]), ReadOnly: yes(o["read_only"])}
	no := func(format string, a ...any) { r.problem(name+": "+format, a...) }
	for _, n := range keys(o) {
		if !slices.Contains(known, n) && !strings.HasPrefix(n, "x-") && o[n] != nil {
			no("%s is not possible on this firewall", n)
		}
	}
	for _, n := range []string{"extends", "volumes_from", "external_links", "device_cgroup_rules", "gpus", "userns_mode", "cgroup_parent", "runtime", "sysctls", "provider", "models", "post_start", "credential_spec", "label_file"} {
		if some(o[n]) {
			no("%s is not possible on this firewall", n)
		}
	}
	if some(o["devices"]) {
		// A file from somewhere must not open hardware to a program.
		r.tell("%s asks for devices of the firewall, and does not get them from a file. Add them under Device passthrough, and choose them in the container.", name)
	}
	if s.Image == "" {
		if o["build"] != nil {
			no("The firewall cannot build an image. Name a ready one with image")
		} else {
			no("There is no image")
		}
	} else if o["build"] != nil {
		r.tell("%s uses the ready image %s. The firewall does not build it.", name, s.Image)
	}
	if yes(o["privileged"]) {
		no("privileged is not possible on this firewall")
	}
	for _, c := range strs(o["cap_add"]) {
		if !slices.Contains(usual, strings.TrimPrefix(strings.ToUpper(c), "CAP_")) {
			no("the capability %s is not possible on this firewall", c)
		}
	}
	for _, n := range []string{"ipc", "pid", "uts", "cgroup"} {
		if v := text1(o[n]); v != "" && v != "private" && v != "shareable" {
			no("%s: %s is not possible on this firewall", n, v)
		}
	}
	for _, v := range strs(o["security_opt"]) {
		if !strings.HasPrefix(v, "no-new-privileges") {
			r.tell("The security_opt %s of %s has no effect. Every container has the limits of this firewall.", v, name)
		}
	}
	switch m := text1(o["network_mode"]); {
	case m == "" || m == "bridge" || m == "default":
	case strings.HasPrefix(m, "service:"):
		s.Network = strings.TrimPrefix(m, "service:")
	case m == "host":
		no("network_mode: host is not possible on this firewall, because it gets around the policies. Name the ports under ports instead")
	default:
		no("network_mode: %s is not possible on this firewall", m)
	}
	s.Command, s.Arguments = r.words(name, "entrypoint", o["entrypoint"]), r.words(name, "command", o["command"])
	r.names(&s, o)
	r.environment(&s, o)
	r.user(&s, o)
	r.size(&s, o)
	r.ports(&s, o)
	r.mounts(&s, o)
	for _, kind := range []string{"configs", "secrets"} {
		r.given(&s, kind, o)
	}
	for _, x := range pairs(o["extra_hosts"], "=", ":") {
		if x.Value == "host-gateway" {
			no("%s: host-gateway is not possible. Use the address of the firewall", x.Name)
			continue
		}
		s.Hosts = append(s.Hosts, Host{strings.ToLower(x.Name), strings.Trim(x.Value, "[]")})
	}
	if d, ok := o["depends_on"].(object); ok {
		for _, n := range keys(d) {
			if text1(part(d, n)["condition"]) == "service_completed_successfully" {
				s.After = append(s.After, n)
			} else {
				r.waits()
			}
		}
	} else if some(o["depends_on"]) {
		r.waits()
	}
	if n, ok := number(o["scale"]); ok && n > 1 {
		r.alone(name, n)
	} else if n, ok := number(part(o, "deploy")["replicas"]); ok && n > 1 {
		r.alone(name, n)
	}
	if text1(o["restart"]) == "no" {
		r.tell("%s is started again whenever it ends, although the file says restart: no.", name)
	}
	if o["healthcheck"] != nil {
		r.tell("A healthcheck has no effect. The firewall starts a program again when it ends, not when it stops answering.")
	}
	return s
}

func (r *reader) waits() {
	r.tell("All programs start at the same time. One that ends because another is not ready is started again until it stays.")
}

func (r *reader) alone(name string, n int) {
	r.tell("%s runs once, not %d times, because this is a single machine.", name, n)
}

// names are those by which the other services can find this one.
func (r *reader) names(s *Service, o object) {
	add := func(n string) {
		if n = strings.ToLower(n); n != "" && n != s.Name {
			once(&s.Names, n)
		}
	}
	add(text1(o["container_name"]))
	add(text1(o["hostname"]))
	if l, ok := o["networks"].(object); ok {
		for _, n := range keys(l) {
			for _, a := range strs(part(l, n)["aliases"]) {
				add(a)
			}
		}
	}
	// A link gives another service one more name.
	for _, l := range strs(o["links"]) {
		if to, alias, ok := strings.Cut(l, ":"); ok && to != alias {
			r.links = append(r.links, [2]string{to, strings.ToLower(alias)})
		}
	}
}

func (r *reader) environment(s *Service, o object) {
	set := func(n, v string) {
		s.Environment = append(slices.DeleteFunc(s.Environment, func(x Variable) bool { return x.Name == n }), Variable{n, v})
	}
	l, ok := o["env_file"].([]any)
	if !ok && some(o["env_file"]) {
		l = []any{o["env_file"]}
	}
	for _, x := range l {
		name, needed := text1(x), true
		if m, ok := x.(object); ok {
			name = text1(m["path"])
			needed = m["required"] == nil || yes(m["required"])
		}
		text, ok := r.file(name)
		switch {
		case ok:
			for _, v := range r.variables(text, name) {
				set(v.Name, v.Value)
			}
		case path.Clean(name) == ".env" && len(r.values) > 0:
			for _, n := range keys(r.values) {
				set(n, r.values[n])
			}
		case needed:
			r.problem("%s: add the file %s, which has its environment", s.Name, name)
		}
	}
	for _, v := range pairs(o["environment"], "=") {
		if v.none {
			// Without a value it comes from around, which is the file with the variables.
			value, ok := r.values[v.Name]
			if !ok {
				continue
			}
			v.Value = value
		}
		set(v.Name, v.Value)
	}
}

func (r *reader) user(s *Service, o object) {
	u := text1(o["user"])
	if u == "" {
		return
	}
	user, group, more := strings.Cut(u, ":")
	id := func(v string) *int {
		n, err := strconv.Atoi(v)
		if v == "root" {
			n, err = 0, nil
		}
		if err != nil {
			r.problem("%s: the user %s needs a number, such as 1000:1000", s.Name, u)
			return nil
		}
		return &n
	}
	if s.User = id(user); more && s.User != nil {
		s.Group = id(group)
	}
}

func (r *reader) size(s *Service, o object) {
	v := o["mem_limit"]
	if m := part(part(part(o, "deploy"), "resources"), "limits")["memory"]; m != nil {
		v = m
	}
	if some(part(part(part(o, "deploy"), "resources"), "reservations")["devices"]) {
		r.problem("%s: devices of the firewall, such as a graphics card, are not possible", s.Name)
	}
	if !some(v) {
		return
	}
	mb, ok := megabytes(text1(v))
	if !ok {
		r.problem("%s: %q is no amount of memory", s.Name, text1(v))
		return
	}
	s.MemoryMb = &mb
}

var sizeRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?)i?b?$`)

func megabytes(s string) (int, bool) {
	m := sizeRE.FindStringSubmatch(strings.ToLower(s))
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	n *= map[string]float64{"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}[m[2]]
	if err != nil || n > 1<<40 {
		return 0, false
	}
	return max(int(math.Ceil(n/(1<<20))), 16), true
}

var portRE = regexp.MustCompile(`^(?:(?:(\[[^\]]*\]|[0-9.]+):)?([0-9]+(?:-[0-9]+)?)?:)?([0-9]+(?:-[0-9]+)?)(?:/(tcp|udp))?$`)

func (r *reader) ports(s *Service, o object) {
	l, _ := o["ports"].([]any)
	for _, x := range l {
		host, published, target, protocol := "", "", "", "tcp"
		if m, ok := x.(object); ok {
			host, published, target = text1(m["host_ip"]), text1(m["published"]), text1(m["target"])
			protocol = cmp.Or(text1(m["protocol"]), protocol)
		} else if m := portRE.FindStringSubmatch(text1(x)); m != nil {
			host, published, target, protocol = strings.Trim(m[1], "[]"), m[2], m[3], cmp.Or(m[4], protocol)
		}
		from, to, ok := span(target)
		out, end := from, to
		if published != "" {
			var fine bool
			out, end, fine = span(published)
			ok = ok && fine && end-out == to-from
		}
		switch {
		case !ok || protocol != "tcp" && protocol != "udp":
			r.problem("%s: %q is not a port, such as 8080:80", s.Name, text1(x))
		case host == "127.0.0.1" || host == "::1":
			r.tell("Port %s of %s is only for the machine itself, so it is not offered to devices.", target, s.Name)
		case to-from >= maxPorts:
			r.problem("%s: %s are too many ports. Up to %d in one line are possible", s.Name, target, maxPorts)
		default:
			if host != "" && host != "0.0.0.0" && host != "::" {
				r.tell("Port %s of %s is not bound to %s. The zones that you choose decide who reaches it.", target, s.Name, host)
			}
			for n := 0; n <= to-from; n++ {
				if p := (Port{protocol, out + n, from + n}); !slices.Contains(s.Ports, p) {
					s.Ports = append(s.Ports, p)
				}
			}
		}
	}
}

func span(s string) (from, to int, ok bool) {
	a, b, more := strings.Cut(s, "-")
	from, err := strconv.Atoi(a)
	to = from
	if more && err == nil {
		to, err = strconv.Atoi(b)
	}
	return from, to, err == nil && from > 0 && to >= from && to <= 65535
}

func (r *reader) mounts(s *Service, o object) {
	l, _ := o["volumes"].([]any)
	for _, x := range l {
		m := Mount{}
		kind := ""
		if v, ok := x.(object); ok {
			kind, m.Source, m.Target, m.ReadOnly = text1(v["type"]), text1(v["source"]), text1(v["target"]), yes(v["read_only"])
			m.Directory = text1(part(v, "volume")["subpath"])
		} else {
			p := strings.Split(text1(x), ":")
			switch len(p) {
			case 1:
				m.Target = p[0]
			case 2, 3:
				m.Source, m.Target = p[0], p[1]
				if len(p) == 3 {
					m.ReadOnly = slices.Contains(strings.Split(p[2], ","), "ro")
				}
			}
			if strings.HasPrefix(m.Source, ".") || strings.HasPrefix(m.Source, "/") || strings.HasPrefix(m.Source, "~") {
				kind = "bind"
			}
		}
		if !path.IsAbs(m.Target) {
			r.problem("%s: %q is not a volume, such as data:/data", s.Name, text1(x))
			continue
		}
		m.Target = path.Clean(m.Target)
		switch kind {
		case "bind":
			r.bind(s, m)
		case "", "volume":
			if v := part(part(r.top, "volumes"), m.Source); some(v["driver_opts"]) || some(v["driver"]) && v["driver"] != "local" {
				r.tell("The data of the volume %s is kept on this firewall, not where its driver says.", m.Source)
			}
			if m.Source == "" {
				m.Source = s.Name + m.Target
			} else {
				m.Source = "volume " + m.Source
			}
			s.Mounts = append(s.Mounts, m)
		case "tmpfs":
			r.scratch(s, m.Target)
		default:
			r.problem("%s: a volume of the type %s is not possible on this firewall", s.Name, kind)
		}
	}
	for _, t := range strs(o["tmpfs"]) {
		t, _, _ = strings.Cut(t, ":")
		r.scratch(s, path.Clean(t))
	}
}

// scratch is a directory in memory. The rest of a container can be written to as well,
// unless the file says otherwise.
func (r *reader) scratch(s *Service, target string) {
	if s.ReadOnly {
		s.Mounts = append(s.Mounts, Mount{Source: s.Name + target, Target: target})
	}
}

// clock are files that tell a container the time zone of the machine.
var clock = []string{"/etc/localtime", "/etc/timezone"}

// machine are directories that are about the machine itself.
var machine = []string{"bin", "boot", "dev", "etc", "lib", "lib64", "proc", "root", "run", "sbin", "sys", "usr", "var"}

// bind is a file or directory beside the file, or one of the machine.
func (r *reader) bind(s *Service, m Mount) {
	source := path.Clean(m.Source)
	r.adopt(source)
	if slices.Contains(clock, source) {
		r.tell("%s does not see the time zone of the firewall. If it needs one, set TZ in its environment, such as TZ=Europe/Brussels.", s.Name)
		return
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(source, "/"), "/")
	// Programs for servers keep their data here.
	data := strings.HasPrefix(source, "/var/lib/") && source != "/var/lib/docker" || strings.HasPrefix(source, "/var/www")
	if source == "/" || path.IsAbs(source) && slices.Contains(machine, first) && !data && r.files[source] == "" {
		if strings.HasSuffix(source, "docker.sock") {
			r.problem("%s: there is no Docker on this firewall, so nothing can use %s", s.Name, source)
		} else {
			r.problem("%s: %s belongs to the firewall itself, so a container cannot use it", s.Name, source)
		}
		return
	}
	if text, ok := r.files[source]; ok {
		once(&r.wanted, m.Source)
		s.Files = append(s.Files, File{m.Target, text})
		return
	}
	inside := 0
	for _, n := range keys(r.files) {
		if rest, ok := strings.CutPrefix(n, source+"/"); ok || source == "." && !path.IsAbs(n) && !strings.HasPrefix(n, "../") {
			if !ok {
				rest = n
			}
			s.Files = append(s.Files, File{path.Join(m.Target, rest), r.files[n]})
			inside++
		}
	}
	file := path.Ext(source) != "" && path.Ext(m.Target) != "" && path.Base(source) != path.Ext(source)
	if m.ReadOnly || file {
		once(&r.wanted, m.Source)
	}
	switch {
	case m.ReadOnly && inside > 0:
		return
	case file:
		r.problem("%s: add the file %s, which it finds at %s", s.Name, m.Source, m.Target)
		return
	case m.ReadOnly && !r.shared(source):
		r.problem("%s: add the files in %s, which it finds in %s", s.Name, m.Source, m.Target)
		return
	}
	if once(&r.maybe, m.Source); inside == 0 {
		r.tell("%s of %s is kept on this firewall, and is empty at first. Files in %s are only copied if you add that directory to the import.", m.Target, s.Name, m.Source)
	}
	m.Source = "directory " + source
	s.Mounts = append(s.Mounts, m)
}

// shared reports whether some service writes to the directory source, so that it is not
// empty for those who only read it.
func (r *reader) shared(source string) bool {
	services := part(r.top, "services")
	for _, n := range keys(services) {
		l, _ := part(services, n)["volumes"].([]any)
		for _, x := range l {
			if v, ok := x.(object); ok {
				if path.Clean(text1(v["source"])) == source && !yes(v["read_only"]) {
					return true
				}
			} else if p := strings.Split(text1(x), ":"); len(p) >= 2 && path.Clean(p[0]) == source && (len(p) == 2 || !slices.Contains(strings.Split(p[2], ","), "ro")) {
				return true
			}
		}
	}
	return false
}

// given adds the configs or secrets of a service, which are files.
func (r *reader) given(s *Service, kind string, o object) {
	l, _ := o[kind].([]any)
	for _, x := range l {
		source, target := text1(x), ""
		if m, ok := x.(object); ok {
			source, target = text1(m["source"]), text1(m["target"])
		}
		target = cmp.Or(target, source)
		if !path.IsAbs(target) {
			target = map[string]string{"configs": "/", "secrets": "/run/secrets/"}[kind] + target
		}
		about, ok := part(r.top, kind)[source].(object)
		if !ok {
			r.problem("%s: the file has no %s under %s", s.Name, source, kind)
			continue
		}
		text, ok := about["content"].(string)
		if n := text1(about["environment"]); !ok && n != "" {
			if text, ok = r.values[n]; !ok {
				r.problem("%s: %s has no value", s.Name, n)
				continue
			}
		}
		if n := text1(about["file"]); !ok && n != "" {
			if text, ok = r.file(n); !ok {
				r.problem("%s: add the file %s, which it finds at %s", s.Name, n, target)
				continue
			}
		}
		if !ok {
			r.problem("%s: the file does not say what is in %s", s.Name, source)
			continue
		}
		s.Files = append(s.Files, File{path.Clean(target), text})
	}
}

func (r *reader) file(name string) (string, bool) {
	once(&r.wanted, name)
	r.adopt(path.Clean(name))
	text, ok := r.files[path.Clean(name)]
	return text, ok
}

// adopt uses a file or directory that came without what it is in, as from a browser, for
// source.
func (r *reader) adopt(source string) {
	base := path.Base(source)
	if source == base || base == ".." {
		return
	}
	if text, ok := r.files[base]; ok && r.files[source] == "" {
		r.files[source] = text
	}
	for _, n := range keys(r.files) {
		if rest, ok := strings.CutPrefix(n, base+"/"); ok && r.files[source+"/"+rest] == "" {
			r.files[source+"/"+rest] = r.files[n]
		}
	}
}
