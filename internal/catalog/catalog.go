// Package catalog has the ready-made apps that can run as containers. It turns
// an app into entries of the configuration, which are ordinary ones afterwards.
package catalog

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipam"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// App is an entry of the catalogue.
type App struct {
	Name, Title, Category, About, Website, Docs, Code, License, Source, After string

	// Logo is a data address, so that browsers load nothing from outside.
	Logo  string
	Terms []Terms
	// Processor is what the processor must be able to do: mongodb or x86-64-v3.
	Processor string
	Web       string
	Ports     []string
	Settings  []Setting
	Parts     []Part
	// System is instead of Parts for an app that is a virtual machine.
	System *System
	// Storage are the volumes with large files, which can be on a NAS.
	Storage []Storage
	// Versions has the newest first. Parts and System have its images.
	Versions []Version
}

// Storage is a volume with large files.
type Storage struct {
	Folder, Title string
	// Part is the container that has it, if that is not the main one.
	Part string
}

// Terms are what the makers of an app ask people to agree to.
type Terms struct{ Title, URL string }

// Version is one to choose from, with its exact images.
type Version struct {
	Version, Notes string
	Added, Tested  string // day, and for what installs itself the version that was tried
	Images         map[string]string
	Disks          map[string]Image
}

// Setting is something to ask the user for.
type Setting struct {
	Name, Title, Help, Placeholder string
	Required, Secret               bool
}

// Part is a container of an app. The main one is first and has no name.
type Part struct {
	Name, Image string
	User        *int
	Volumes     []string
	Arguments   []string
	Environment map[string]string
	MemoryMb    int
	WaitFor     string
	// Companion runs in the pod of the main one.
	Companion bool
}

// containers are the parts that are containers of their own, with the main one first.
// Of a virtual machine, that is the machine.
func (a App) containers() []Part {
	if a.System != nil {
		return []Part{{MemoryMb: a.System.MemoryMb}}
	}
	return slices.DeleteFunc(slices.Clone(a.Parts), func(p Part) bool { return p.Companion })
}

// Find returns the app called name.
func Find(name string) (App, bool) {
	all := All()
	i := slices.IndexFunc(all, func(a App) bool { return a.Name == name })
	if i < 0 {
		return App{}, false
	}
	return all[i], true
}

// key is what a version calls the part.
func (p Part) key() string { return cmp.Or(p.Name, "main") }

// at returns the app with the images of a version.
func (a App) at(v Version) App {
	if a.System != nil {
		s := *a.System
		s.Version, s.Images = v.Version, v.Disks
		a.System = &s
		return a
	}
	a.Parts = slices.Clone(a.Parts)
	for i, p := range a.Parts {
		a.Parts[i].Image = v.Images[p.key()]
	}
	return a
}

func (a App) memory() int {
	if a.System != nil {
		return a.System.MemoryMb
	}
	n := 0
	for _, p := range a.Parts {
		n += p.MemoryMb
	}
	return n
}

// ref is the value of App in a container.
func (a App) ref(p Part) string {
	if p.Name == "" {
		return a.Name
	}
	return a.Name + "/" + p.Name
}

func partName(name string, p Part) string {
	if p.Name == "" {
		return name
	}
	return name + "-" + p.Name
}

// split takes an image apart.
func split(image string) (repository, tag string) {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		return image[:i], image[i+1:]
	}
	return image, ""
}

// Version is the newest one.
func (a App) Version() string { return a.Versions[0].Version }

func filled(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Info describes the app and says whether this machine can run it.
func (a App) Info(m Machine) api.ContainerApp {
	out := api.ContainerApp{Name: a.Name, Title: a.Title, Category: a.Category, About: a.About, Website: a.Website, License: a.License, Source: a.Source,
		After: a.After, Version: a.Version(), MemoryMb: a.memory(), Ports: a.Ports, Terms: []api.AppTerms{}, Settings: []api.AppSetting{}, Volumes: a.volumes(),
		Machine: a.System != nil, HasWeb: a.Web != "", Versions: []api.AppVersion{}}
	for _, v := range a.Versions {
		out.Versions = append(out.Versions, api.AppVersion{Version: v.Version, Notes: filled(v.Notes), Added: filled(v.Added), Tested: filled(v.Tested)})
	}
	out.Logo, out.Docs, out.Code = filled(a.Logo), filled(a.Docs), filled(a.Code)
	for _, t := range a.Terms {
		out.Terms = append(out.Terms, api.AppTerms{Title: t.Title, Url: t.URL})
	}
	for _, s := range a.settings() {
		out.Settings = append(out.Settings, api.AppSetting{Name: s.Name, Title: s.Title, Help: filled(s.Help), Placeholder: filled(s.Placeholder), Required: s.Required, Secret: s.Secret})
	}
	out.Problem = filled(m.problem(a))
	if need := int64(a.memory()) << 20; m.Memory > 0 && need > m.Memory/2 {
		out.Warning = model.Ptr(fmt.Sprintf("It may use up to %.1f GB of the %.1f GB of memory in this firewall", float64(need)/1e9, float64(m.Memory)/1e9))
	}
	return out
}

// volumes lists what the app keeps, with the large ones first.
func (a App) volumes() []api.AppVolume {
	out := []api.AppVolume{}
	for _, s := range a.Storage {
		out = append(out, api.AppVolume{Path: s.Folder, Part: filled(s.Part), Title: filled(s.Title), Bulk: true})
	}
	for _, p := range a.Parts {
		for _, v := range p.Volumes {
			if !slices.ContainsFunc(a.Storage, func(s Storage) bool { return s.Part == p.Name && s.Folder == v }) {
				out = append(out, api.AppVolume{Path: v, Part: filled(p.Name)})
			}
		}
	}
	return out
}

// onProfiles returns the volumes of a part that stay on the firewall, and the disks on
// storage profiles that r asks for instead of the others.
func onProfiles(p Part, r api.InstallRequest) (volumes []string, disks *[]api.ContainerDisk) {
	var on []api.ContainerDisk
	for _, v := range p.Volumes {
		i := slices.IndexFunc(model.List(r.Disks), func(d api.InstallDisk) bool {
			return d.Path == v && model.Str(d.Part) == p.Name
		})
		if i < 0 {
			volumes = append(volumes, v)
			continue
		}
		d := (*r.Disks)[i]
		on = append(on, api.ContainerDisk{Path: v, Profile: d.Profile, Folder: d.Folder, SizeGb: d.SizeGb})
	}
	if on != nil {
		disks = &on
	}
	return volumes, disks
}

// checkDisks refuses a request for a volume that the app does not have, or for a profile
// that does not exist.
func checkDisks(c model.Config, a App, r api.InstallRequest) error {
	var seen []string
	for _, d := range model.List(r.Disks) {
		part := model.Str(d.Part)
		if !slices.ContainsFunc(a.Parts, func(p Part) bool { return p.Name == part && slices.Contains(p.Volumes, d.Path) }) {
			return fmt.Errorf("%s keeps nothing in %s", strings.TrimSpace(a.Title+" "+part), d.Path)
		}
		if slices.Contains(seen, part+d.Path) {
			return fmt.Errorf("%s has more than one disk", d.Path)
		}
		seen = append(seen, part+d.Path)
		if _, ok := model.StorageProfile(c, d.Profile); !ok {
			return fmt.Errorf("there is no storage profile %q", d.Profile)
		}
	}
	return nil
}

// Machine is what counts about the computer.
type Machine struct {
	Arch     string
	Features []string // of the processor
	Memory   int64
	// NoMachines is why virtual machines do not run here, or nothing.
	NoMachines string
}

// ThisMachine looks at the computer it runs on.
func ThisMachine() Machine {
	m := Machine{Arch: runtime.GOARCH}
	b, _ := os.ReadFile("/proc/cpuinfo")
	for l := range strings.Lines(string(b)) {
		if k, v, _ := strings.Cut(l, ":"); strings.TrimSpace(k) == "flags" || strings.TrimSpace(k) == "Features" {
			m.Features = strings.Fields(v)
			break
		}
	}
	b, _ = os.ReadFile("/proc/meminfo")
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "MemTotal:" {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			m.Memory = n << 10
		}
	}
	return m
}

// problem says why an app cannot run here, or nothing.
func (m Machine) problem(a App) string {
	if a.System != nil {
		return m.systemProblem(a)
	}
	if a.Processor != "mongodb" {
		return ""
	}
	// MongoDB 5 and later need AVX, or ARMv8.2.
	if m.Arch == "arm64" && !slices.Contains(m.Features, "dcpop") && !slices.Contains(m.Features, "asimddp") {
		return "Its database needs a newer processor (ARMv8.2), such as that of a Raspberry Pi 5"
	}
	if m.Arch == "amd64" && !slices.Contains(m.Features, "avx") {
		return "Its database needs a processor with AVX, which this one does not have"
	}
	return ""
}

// Surroundings is what the configuration does not tell.
type Surroundings struct {
	Machine
	// Seen reports whether a device used an address, as far as the firewall noticed.
	Seen func(netip.Addr) bool
	// Device asks the network of iface who has an address now, and returns the
	// hardware address. Without it, only Seen counts.
	Device func(iface string, a netip.Addr) string
	// Own is the IPv4 address that an interface of the firewall got from a server.
	Own func(iface string) netip.Addr
	// Plan is the address plan of an effective configuration.
	Plan func(model.Config) *ipam.Plan
	// HasData reports whether a container of that name left data behind.
	HasData func(name string) bool
}

// Installed is what Install did.
type Installed struct {
	Name, Address, Web string
	Notes              []string
}

var blank = regexp.MustCompile(`\{([A-Za-z_]+(?:/[a-z]+)?)\}`)

func fill(s string, values map[string]string) string {
	return blank.ReplaceAllStringFunc(s, func(m string) string { return values[m[1:len(m)-1]] })
}

// Install adds an app to c.
func Install(c *model.Config, a App, r api.InstallRequest, s Surroundings) (Installed, error) {
	var out Installed
	if want := model.Str(r.Version); want != "" {
		i := slices.IndexFunc(a.Versions, func(v Version) bool { return v.Version == want })
		if i < 0 {
			return out, fmt.Errorf("the catalogue has no version %s of %s", want, a.Title)
		}
		a = a.at(a.Versions[i])
	}
	if p := s.problem(a); p != "" {
		return out, errors.New(p)
	}
	if len(a.Terms) > 0 && !model.Bool(r.AcceptTerms) {
		var l []string
		for _, t := range a.Terms {
			l = append(l, t.Title+", "+t.URL)
		}
		return out, fmt.Errorf("accept the terms of %s first: %s", a.Title, strings.Join(l, "; "))
	}
	if err := checkDisks(*c, a, r); err != nil {
		return out, err
	}
	values := map[string]string{"secret": secret()}
	if err := settings(a, r, values); err != nil {
		return out, err
	}
	name, err := freeName(*c, a, model.Str(r.Name))
	if err != nil {
		return out, err
	}
	for _, p := range a.containers() {
		if n := partName(name, p); s.HasData(n) {
			if uses(a, "secret") {
				return out, fmt.Errorf("data of an earlier container %s is still on this firewall, and has another password. Delete it first, or use another name", n)
			}
			if a.System != nil {
				out.Notes = append(out.Notes, "It goes on with the disk of an earlier machine "+n+", with the users and passwords in there. To begin anew, delete that data first.")
				continue
			}
			out.Notes = append(out.Notes, "It goes on with the data that an earlier container "+n+" left on this firewall.")
		}
	}
	front, err := newFront(*c, a, r, s)
	if err != nil {
		return out, err
	}
	iface, want := model.Str(r.Interface), model.Str(r.Address)
	if front != nil {
		iface, want = "", ""
	}
	if iface == "" {
		iface = network(c, s)
	}
	planNetwork(c, iface)
	zone := zoneOf(*c, iface)
	e := model.Effective(*c)
	if i, ok := model.FindInterface(e, iface); ok {
		if err := mayGive(e, i, s); err != nil {
			return out, err
		}
	}
	own := a.containers()
	free, err := addresses(e, iface, want, len(own), a.System != nil, s)
	if err != nil {
		return out, err
	}
	for i, p := range own {
		k := "address"
		if p.Name != "" {
			k += "/" + p.Name
		}
		values[k] = free[i].String()
	}
	if a.System != nil {
		x, err := a.machine(s.Arch, name, iface, values)
		if err != nil {
			return out, err
		}
		x.Address = note(c, name, a.Title, iface, free[0])
		c.VirtualMachines = model.Ptr(append(slices.Clone(model.Machines(*c)), x))
		own = nil
	}
	list := slices.Clone(model.Containers(*c))
	configure := func(p Part) (volumes, arguments *[]string, environment *[]api.ContainerSetting, disks *[]api.ContainerDisk) {
		local, disks := onProfiles(p, r)
		if len(local) > 0 {
			volumes = &local
		}
		if len(p.Arguments) > 0 {
			arguments = &p.Arguments
		}
		var env []api.ContainerSetting
		for _, k := range slices.Sorted(maps.Keys(p.Environment)) {
			if v := front.fill(a, p.Environment[k], values); v != "" {
				env = append(env, api.ContainerSetting{Name: k, Value: v})
			}
		}
		if env != nil {
			environment = &env
		}
		return volumes, arguments, environment, disks
	}
	for i, p := range own {
		x := api.Container{Name: partName(name, p), App: model.Ptr(a.ref(p)), Image: p.Image, Interface: iface, User: p.User, MemoryMb: &p.MemoryMb}
		x.Address = note(c, x.Name, a.Title, iface, free[i])
		x.Volumes, x.Arguments, x.Environment, x.Disks = configure(p)
		if p.Name == "" {
			var with []api.ContainerCompanion
			for _, p := range a.Parts {
				if p.Companion {
					y := api.ContainerCompanion{Name: p.Name, Image: p.Image, User: p.User, MemoryMb: &p.MemoryMb}
					y.Volumes, y.Arguments, y.Environment, y.Disks = configure(p)
					with = append(with, y)
				}
			}
			if with != nil {
				x.Companions = &with
			}
			x.Description = &a.Title
		} else {
			x.Description = model.Ptr("Part of " + name)
		}
		if p.WaitFor != "" {
			x.WaitFor = model.Ptr(fill(p.WaitFor, values))
		}
		list = append(list, x)
	}
	if len(list) > 0 {
		c.Containers = &list
	}
	if err := open(c, a, name, free[0], zone, model.List(r.From), front); err != nil {
		return out, err
	}
	if r.Publish != nil {
		notes, err := publish(c, a, name, iface, *r.Publish, s)
		if err != nil {
			return out, err
		}
		out.Notes = append(out.Notes, notes...)
	}
	switch i := slices.IndexFunc(c.Zones, func(z api.Zone) bool { return z.Name == zone }); {
	case i < 0:
		out.Notes = append(out.Notes, iface+" is in no zone, so nothing gets to the app or out of it. Add it to one.")
	case !slices.Contains(model.List(c.Zones[i].Access), api.ZoneAccessDns):
		out.Notes = append(out.Notes, "The app cannot look up names, because the zone "+zone+" has no access to DNS of the firewall.")
	}
	out.Name, out.Address, out.Web = name, values["address"], front.fill(a, a.Web, values)
	if front != nil {
		if front.note != "" {
			out.Notes = append(out.Notes, front.note)
		}
		if at, _, _ := strings.Cut(front.host, ":"); at != "" {
			out.Address = at
			out.Notes = append(out.Notes, "Devices only know it as "+at+". Wherever the app or a device asks for the address of the app, enter that one.")
		} else {
			out.Web = ""
		}
	}
	if w := publishedAt(*c, name); w != "" {
		out.Web = w
	}
	if a.After != "" {
		out.Notes = append(out.Notes, a.After)
	}
	return out, nil
}

func secret() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// uses reports whether a setting of the app has the value called name.
func uses(a App, name string) bool {
	for _, p := range a.Parts {
		for _, v := range p.Environment {
			if strings.Contains(v, "{"+name+"}") {
				return true
			}
		}
	}
	return false
}

func settings(a App, r api.InstallRequest, values map[string]string) error {
	for _, g := range model.List(r.Settings) {
		if !slices.ContainsFunc(a.settings(), func(s Setting) bool { return s.Name == g.Name }) {
			return fmt.Errorf("%s has no setting %q", a.Title, g.Name)
		}
		values[g.Name] = strings.TrimSpace(g.Value)
	}
	for _, s := range a.settings() {
		if s.Required && values[s.Name] == "" {
			return fmt.Errorf("%s needs the setting %s: %s", a.Title, s.Name, s.Title)
		}
	}
	return nil
}

// freeName finds a name for which neither a container nor an object exists.
func freeName(c model.Config, a App, want string) (string, error) {
	taken := func(name string) string {
		for _, p := range a.containers() {
			n := partName(name, p)
			if !model.ContainerName(n) {
				return fmt.Sprintf("%q cannot be the name of a container. Use small letters, digits and dashes, starting with a letter", n)
			}
			if slices.ContainsFunc(model.Containers(c), func(x api.Container) bool { return x.Name == n }) {
				return fmt.Sprintf("there is already a container %s", n)
			}
			if slices.ContainsFunc(model.Machines(c), func(x api.VirtualMachine) bool { return x.Name == n }) {
				return fmt.Sprintf("there is already a virtual machine %s", n)
			}
		}
		for _, n := range []string{name, name + frontSuffix, name + webSuffix} {
			if named(c, n) {
				return fmt.Sprintf("there is already an address object %s", n)
			}
		}
		if slices.ContainsFunc(model.List(c.ServerPools), func(x api.ServerPool) bool { return x.Name == name }) {
			return fmt.Sprintf("there is already a load balancer %s", name)
		}
		for _, x := range c.Services {
			if x.Name == name+"-tcp" || x.Name == name+"-udp" {
				return fmt.Sprintf("there is already a service %s", x.Name)
			}
		}
		return ""
	}
	if want != "" {
		if t := taken(want); t != "" {
			return "", errors.New(t)
		}
		return want, nil
	}
	name := a.Name
	for i := 2; taken(name) != ""; i++ {
		name = fmt.Sprintf("%s-%d", a.Name, i)
	}
	return name, nil
}

func zoneOf(c model.Config, iface string) string {
	for _, z := range c.Zones {
		if slices.Contains(z.Interfaces, iface) {
			return z.Name
		}
	}
	return ""
}

// networks returns the IPv4 networks of an interface.
func networks(i api.Interface) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range model.List(i.Addresses) {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p.Bits() < 32 {
			out = append(out, p)
		}
	}
	return out
}

// joins reports whether something can be a device in the network of i: a container on
// a bridge with a fixed address, and a machine on every interface with a network.
func joins(i api.Interface, machine bool) bool {
	if machine {
		return model.HoldsMachines(i) && (i.Mode == api.InterfaceModeDhcp || len(networks(i)) > 0)
	}
	return i.Type == api.InterfaceTypeBridge && i.Mode != api.InterfaceModeDhcp && len(networks(i)) > 0
}

// addresses finds free ones for n containers, or for a machine. The first is want, if
// given.
func addresses(c model.Config, iface, want string, n int, machine bool, s Surroundings) ([]netip.Addr, error) {
	i, ok := model.FindInterface(c, iface)
	switch {
	case !ok:
		return nil, fmt.Errorf("there is no interface %q", iface)
	case machine && !joins(i, true):
		return nil, fmt.Errorf("%s has no IPv4 network where a virtual machine could get an address", iface)
	case machine && (want != "" || i.Mode == api.InterfaceModeDhcp):
		a, err := spare(c, i, want, s)
		return []netip.Addr{a}, err
	case !machine && i.Type != api.InterfaceTypeBridge:
		return nil, fmt.Errorf("%q is not a bridge", iface)
	}
	return free(c, i, want, n, s)
}

// free finds addresses in the network of i that nothing uses.
func free(c model.Config, i api.Interface, want string, n int, s Surroundings) ([]netip.Addr, error) {
	nets, iface := networks(i), i.Name
	if len(nets) == 0 {
		return nil, fmt.Errorf("%s has no fixed IPv4 address", iface)
	}
	// More addresses of the firewall, such as those of other apps.
	used := map[netip.Addr]bool{}
	for _, s := range model.List(i.Addresses) {
		if p, err := netip.ParsePrefix(s); err == nil {
			used[p.Addr()] = true
		}
	}
	for _, x := range model.Containers(c) {
		if a, err := netip.ParseAddr(x.Address); err == nil {
			used[a] = true
		}
	}
	for _, x := range model.Machines(c) {
		if a, err := netip.ParseAddr(x.Address); err == nil {
			used[a] = true
		}
	}
	type pool struct{ from, to netip.Addr }
	var pools []pool
	for _, d := range c.Dhcp {
		if d.Interface != iface {
			continue
		}
		from, err1 := netip.ParseAddr(d.Start)
		to, err2 := netip.ParseAddr(d.End)
		if err1 == nil && err2 == nil {
			pools = append(pools, pool{from, to})
		}
		for _, r := range model.List(d.Reservations) {
			if a, err := netip.ParseAddr(r.Address); err == nil {
				used[a] = true
			}
		}
	}
	var out []netip.Addr
	if want != "" {
		a, err := netip.ParseAddr(want)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address", want)
		}
		if used[a] {
			return nil, fmt.Errorf("%s is already in use", a)
		}
		if slices.ContainsFunc(pools, func(l pool) bool { return !a.Less(l.from) && !l.to.Less(a) }) {
			return nil, fmt.Errorf("the DHCP server hands out %s. Choose an address outside its range", a)
		}
		if err := s.unused(iface, a); err != nil {
			return nil, err
		}
		out, used[a] = append(out, a), true
	}
	for _, p := range nets {
		// The low ones are where people put things themselves.
		a := p.Masked().Addr()
		for range 9 {
			if p.Bits() <= 27 {
				a = a.Next()
			}
		}
		planned := model.PlanTaken(c, model.VrfOf(c)[iface], p)
		for a = a.Next(); len(out) < n && p.Contains(a) && p.Contains(a.Next()); a = a.Next() {
			if ipset.Contains(planned, a) || a == p.Addr() || used[a] || s.Seen(a) || slices.ContainsFunc(pools, func(l pool) bool { return !a.Less(l.from) && !l.to.Less(a) }) || s.unused(iface, a) != nil {
				continue
			}
			out = append(out, a)
		}
	}
	if len(out) < n {
		return nil, fmt.Errorf("the network of %s has not enough free addresses", iface)
	}
	return out, nil
}

// unused refuses an address that a device on the network of iface has.
func (s Surroundings) unused(iface string, a netip.Addr) error {
	if s.Device == nil {
		return nil
	}
	if mac := s.Device(iface, a); mac != "" {
		return fmt.Errorf("%s is already in use on the network of %s, by the device with the hardware address %s. Choose another address", a, iface, mac)
	}
	return nil
}

// network returns the bridge for apps. It makes one in a zone of its own,
// which may use DNS and the internet, unless that exists already.
func network(c *model.Config, s Surroundings) string {
	name, e := "apps", model.Effective(*c)
	for n := 2; ; n++ {
		i, ok := model.FindInterface(e, name)
		if ok && i.Type == api.InterfaceTypeBridge && i.Mode == api.InterfaceModeStatic && len(networks(i)) > 0 {
			return name
		}
		if !ok && !named(*c, name) && !slices.ContainsFunc(c.Zones, func(z api.Zone) bool { return z.Name == name }) {
			break
		}
		name = fmt.Sprintf("apps-%d", n)
	}
	address, ok := block(*c, s)
	if ok {
		address = netip.PrefixFrom(address.Addr().Next(), address.Bits())
	} else {
		address = freeNetwork(*c)
	}
	entered := address.String()
	if planning(*c) {
		entered = name
		c.Subnets = model.Ptr(append(slices.Clone(model.List(c.Subnets)), api.Subnet{Name: name, Prefix: address.Masked().String(), Description: model.Ptr(appsDescription)}))
	}
	c.Interfaces = append(c.Interfaces, api.Interface{Name: name, Description: model.Ptr(appsDescription), Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic,
		Members: &[]string{}, Addresses: &[]string{entered}})
	c.Zones = append(c.Zones, api.Zone{Name: name, Interfaces: []string{name}, Access: &[]api.ZoneAccess{api.ZoneAccessDns}})
	// The internet is where addresses are translated.
	var to []string
	senders := model.Effective(*c).SourceNat
	for _, n := range senders {
		if !model.Bool(n.Disabled) && !model.Bool(n.Keep) && !slices.Contains(to, n.To) && slices.ContainsFunc(c.Zones, func(z api.Zone) bool { return z.Name == n.To }) {
			to = append(to, n.To)
		}
	}
	for _, z := range to {
		rule := name + "-to-" + z
		if !slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return p.Name == rule }) {
			c.Policies = append(c.Policies, api.Policy{Name: rule, From: name, To: z, Action: api.PolicyActionAllow})
		}
		all := func(n api.SourceNat) bool {
			return n.To == z && !model.Bool(n.Disabled) && model.Str(n.From) == "" && !model.Bool(n.Keep) && len(model.List(n.Sources))+len(model.List(n.Destinations))+len(model.List(n.Services))+len(model.List(n.Tags)) == 0
		}
		if !slices.ContainsFunc(senders, all) && !slices.ContainsFunc(model.List(c.Standards), func(s api.Standard) bool { return s.Name == rule }) {
			c.Standards = model.Ptr(append(slices.Clone(model.List(c.Standards)), api.Standard{Name: rule, From: model.Ptr(name), To: z, Sender: &api.PolicySender{Use: model.Ptr(api.PolicySenderUseOutgoing)}}))
		}
	}
	return name
}

// appsDescription also tells the networks that the firewall made itself.
const appsDescription = "Network for apps on this firewall"

// freeNetwork finds a network that nothing in the configuration touches.
func freeNetwork(c model.Config) netip.Prefix {
	var used []netip.Prefix
	add := func(s string) {
		if p, err := netip.ParsePrefix(s); err == nil && p.Bits() > 0 {
			used = append(used, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			used = append(used, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, i := range c.Interfaces {
		for _, s := range model.List(i.Addresses) {
			add(s)
		}
	}
	for _, r := range c.Routes {
		add(r.Destination)
	}
	for _, a := range c.Addresses {
		for _, s := range model.List(a.Values) {
			add(s)
		}
	}
	for _, x := range model.Plan(c) {
		add(x.Prefix)
	}
	for n := 50; n < 250; n++ {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(n), 1}), 24)
		if !slices.ContainsFunc(used, p.Overlaps) {
			return p
		}
	}
	return netip.MustParsePrefix("172.31.250.1/24")
}

// ports are those of the app with a protocol.
func (a App) ports(protocol string) []string {
	var out []string
	for _, p := range a.Ports {
		if k, n, _ := strings.Cut(p, "/"); k == protocol {
			out = append(out, n)
		}
	}
	return out
}

// open lets zones reach the ports of the app, at the address of the app or at
// front.
func open(c *model.Config, a App, name string, to netip.Addr, zone string, from []string, front *front) error {
	if front != nil {
		from = front.from
		if slices.Contains(from, zone) {
			return fmt.Errorf("devices in zone %s are in the network of the app and use its own address, so leave this zone out", zone)
		}
	}
	from = slices.DeleteFunc(slices.Clone(from), func(z string) bool { return z == zone })
	if len(from) == 0 {
		return nil
	}
	if zone == "" {
		return errors.New("its interface is in no zone, so no policy can let anybody reach the app")
	}
	// In the address plan it has this name already.
	if !named(*c, name) {
		c.Addresses = append(c.Addresses, api.Address{Name: name, Type: api.AddressTypeStatic, Description: &a.Title, Values: &[]string{to.String()}})
	}
	var services []string
	for _, protocol := range []api.ServiceProtocol{api.ServiceProtocolTcp, api.ServiceProtocolUdp} {
		if ports := a.ports(string(protocol)); len(ports) > 0 {
			n := name + "-" + string(protocol)
			c.Services = append(c.Services, api.Service{Name: n, Description: &a.Title, Protocol: protocol, Ports: &ports})
			services = append(services, n)
		}
	}
	destinations, sendTo := &[]string{name}, (*api.SendTo)(nil)
	if front != nil {
		if front.port != 0 {
			n := len(c.Services) - 1
			c.Services[n].Ports = &[]string{strconv.Itoa(front.port)}
		}
		sendTo, destinations = front.place(c, a, name)
	}
	for i, z := range from {
		if slices.Contains(from[:i], z) {
			continue
		}
		if !slices.ContainsFunc(c.Zones, func(x api.Zone) bool { return x.Name == z }) {
			return fmt.Errorf("there is no zone %q", z)
		}
		p := api.Policy{Name: z + "-to-" + name, From: z, To: zone, Action: api.PolicyActionAllow, Destinations: destinations, SendTo: sendTo, Services: model.Ptr(slices.Clone(services))}
		if slices.ContainsFunc(c.Policies, func(x api.Policy) bool { return x.Name == p.Name }) {
			return fmt.Errorf("there is already a policy %s", p.Name)
		}
		c.Policies = insert(*c, p)
	}
	return nil
}

// insert returns the policies of c with p where it takes effect.
func insert(c model.Config, p api.Policy) []api.Policy {
	// Exceptions that somebody made before stay in force. Only a policy that
	// stops everything else would hide the new one.
	at := slices.IndexFunc(c.Policies, func(x api.Policy) bool {
		return x.From == p.From && x.To == p.To && x.Action != api.PolicyActionAllow && len(model.List(x.Sources))+len(model.List(x.Users))+len(model.List(x.Destinations))+len(model.List(x.Services))+len(model.List(x.Apps))+len(model.List(x.Tags)) == 0
	})
	if at < 0 {
		at = len(c.Policies)
	}
	if p.SendTo != nil && p.Destinations != nil {
		// Before what is sent on from all addresses, which takes this one too.
		if all := slices.IndexFunc(c.Policies, func(x api.Policy) bool {
			return x.From == p.From && x.SendTo != nil && len(model.List(x.Destinations)) == 0
		}); all >= 0 {
			at = min(at, all)
		}
	}
	return slices.Insert(slices.Clone(c.Policies), at, p)
}

// ErrNotInstalled is the answer for a container that is not the main one of an
// app.
var ErrNotInstalled = errors.New("there is no installed app with this name")

// parts returns the containers of the app whose main container is name, with
// what the catalogue says about each.
func parts(c model.Config, name string) (App, map[string]Part, error) {
	for _, x := range model.Machines(c) {
		if a := model.Str(x.App); x.Name == name && a != "" {
			app, _ := Find(a)
			return app, map[string]Part{name: {}}, nil
		}
	}
	i := slices.IndexFunc(model.Containers(c), func(x api.Container) bool { return x.Name == name })
	if i < 0 {
		return App{}, nil, ErrNotInstalled
	}
	main := model.Str(model.Containers(c)[i].App)
	if main == "" || strings.Contains(main, "/") {
		return App{}, nil, ErrNotInstalled
	}
	a, _ := Find(main)
	out := map[string]Part{}
	for _, x := range model.Containers(c) {
		of, part, more := strings.Cut(model.Str(x.App), "/")
		if of != main || !more && x.Name != name || more && x.Name != name+"-"+part {
			continue
		}
		p := Part{}
		if j := slices.IndexFunc(a.Parts, func(p Part) bool { return p.Name == part }); j >= 0 {
			p = a.Parts[j]
		}
		out[x.Name] = p
	}
	return a, out, nil
}

// companion finds what the catalogue says about one in the main container of a.
func companion(a App, name string) (Part, bool) {
	i := slices.IndexFunc(a.Parts, func(p Part) bool { return p.Companion && p.Name == name })
	if i < 0 {
		return Part{}, false
	}
	return a.Parts[i], true
}

var numbers = regexp.MustCompile(`\d+`)

// newer reports whether image is a later version of the same thing than old. The
// makers also build a version again, for example with fixes in what it is based on.
// The catalogue never goes back, so its build is the later one.
func newer(image, old string) bool {
	r1, t1 := split(image)
	r2, t2 := split(old)
	if r1 != r2 {
		return false
	}
	if t1 == t2 {
		_, d1, _ := strings.Cut(image, "@")
		_, d2, _ := strings.Cut(old, "@")
		return d1 != "" && d2 != "" && d1 != d2
	}
	n := func(tag string) []int {
		var out []int
		for _, s := range numbers.FindAllString(tag, -1) {
			i, _ := strconv.Atoi(s)
			out = append(out, i)
		}
		return out
	}
	// Without numbers, such as latest, nobody knows.
	a, b := n(t1), n(t2)
	return len(b) > 0 && slices.Compare(a, b) > 0
}

// Update gives the app called name the images of the catalogue.
func Update(c *model.Config, name string) error {
	a, ps, err := parts(*c, name)
	if err != nil {
		return err
	}
	if a.System != nil {
		return errors.New(name + " is a virtual machine. Update the system in it, as on any other computer")
	}
	list := slices.Clone(model.Containers(*c))
	found := false
	for i, x := range list {
		if p, ok := ps[x.Name]; ok && newer(p.Image, x.Image) {
			list[i].Image, found = p.Image, true
		}
		if x.Name != name {
			continue
		}
		with := slices.Clone(model.Companions(x))
		for k, y := range with {
			if p, ok := companion(a, y.Name); ok && newer(p.Image, y.Image) {
				with[k].Image, found = p.Image, true
				list[i].Companions = &with
			}
		}
	}
	if !found {
		if a.Name == "" {
			return errors.New("this app is no longer in the catalogue")
		}
		return errors.New("the catalogue has no newer version of " + name)
	}
	c.Containers = &list
	return nil
}

// attempt changes c, unless something still uses what change takes away, which shows
// as a new problem.
func attempt(c *model.Config, change func(*model.Config)) {
	next := *c
	change(&next)
	if len(model.Validate(next)) <= len(model.Validate(*c)) {
		*c = next
	}
}

// Remove takes the app called name out of c, with what Install added for it
// alone.
func Remove(c *model.Config, name string) error {
	if _, _, err := parts(*c, name); errors.Is(err, ErrNotInstalled) {
		return removeProject(c, name)
	} else if err != nil {
		return err
	}
	return Delete(c, name)
}

// addressOf is the address of the container or virtual machine called name.
func addressOf(c model.Config, name string) string {
	for _, x := range model.Containers(c) {
		if x.Name == name {
			return x.Address
		}
	}
	for _, x := range model.Machines(c) {
		if x.Name == name {
			return x.Address
		}
	}
	return ""
}

// Describe adds to the state of the main container of an app where to open it, and
// whether the catalogue has a newer version. c is the effective configuration with its
// secrets, and live tells the address that an interface got from a server.
func Describe(s *api.ContainerStatus, x api.Container, c model.Config, live func(iface string) netip.Addr) {
	s.App = x.App
	a, ps, err := parts(c, x.Name)
	if err != nil || a.Name == "" {
		return
	}
	values := map[string]string{"address": x.Address}
	for k, v := range a.Parts[0].Environment {
		// Only what is no secret can be part of an address.
		for _, g := range a.Settings {
			if v == "{"+g.Name+"}" && !g.Secret {
				for _, e := range model.List(x.Environment) {
					if e.Name == k {
						values[g.Name] = e.Value
					}
				}
			}
		}
	}
	s.Web = a.opensAt(c, x.Name, values, live)
	version := a.Version()
	if _, tag := split(x.Image); strings.HasPrefix(strings.TrimPrefix(tag, "v"), version) {
		version = "newer build of " + version
	}
	for _, y := range model.Containers(c) {
		if p, ok := ps[y.Name]; ok && newer(p.Image, y.Image) {
			s.Newer = &version
		}
	}
	for _, y := range model.Companions(x) {
		if p, ok := companion(a, y.Name); ok && newer(p.Image, y.Image) {
			s.Newer = &version
		}
	}
}

// opensAt is where a browser opens the app called name, or nothing. values has its
// address.
func (a App) opensAt(c model.Config, name string, values map[string]string, live func(iface string) netip.Addr) *string {
	web := a.Web
	if host, moved := forwardedAt(c, a, values["address"], live); host != "" {
		values["address"] = host
		if moved {
			web = strings.ReplaceAll(web, "{address}:"+strconv.Itoa(webPort(a)), "{address}")
		}
	}
	if w := publishedAt(c, name); w != "" {
		return &w
	}
	if w := fill(web, values); strings.HasPrefix(w, "http://") || strings.HasPrefix(w, "https://") {
		return &w
	}
	return nil
}

// Newest returns the image that the catalogue has for a container of an app, or for its
// companion, if that is a later one. known is false for an image that somebody chose
// themselves, about which the catalogue says nothing.
func Newest(x api.Container, companion, image string) (next string, known bool) {
	app, part, _ := strings.Cut(model.Str(x.App), "/")
	a, ok := Find(app)
	if !ok {
		return "", false
	}
	if companion != "" {
		part = companion
	}
	for _, p := range a.Parts {
		if r1, _ := split(p.Image); p.Name == part {
			r2, tag := split(image)
			if r1 != r2 || !numbers.MatchString(tag) {
				return "", false
			}
			if newer(p.Image, image) {
				return p.Image, true
			}
			return "", true
		}
	}
	return "", false
}
