// Package catalog has the ready-made apps that can run as containers. It turns
// an app into entries of the configuration, which are ordinary ones afterwards.
package catalog

import (
	"bytes"
	"crypto/rand"
	_ "embed"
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

	"gopkg.in/yaml.v3"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ipset"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

//go:embed apps.yaml
var file []byte

// App is an entry of apps.yaml.
type App struct {
	Name, Title, Category, About, Website, License, Source, After string

	Terms []struct{ Title, URL string }
	// Processor is what the processor must be able to do.
	Processor string
	Web       string
	Ports     []string
	Settings  []Setting
	Parts     []Part
}

// Setting is something to ask the user for.
type Setting struct {
	Name, Title, Help, Placeholder string
	Required, Secret               bool
}

// Part is a container of an app. The main one is first and has no name.
type Part struct {
	Name, Image string
	Tags        string // for update.py
	User        *int
	Volumes     []string
	Arguments   []string
	Environment map[string]string
	MemoryMb    int    `yaml:"memoryMb"`
	WaitFor     string `yaml:"waitFor"`
}

// All lists the apps.
var All = mustLoad()

func mustLoad() []App {
	d := yaml.NewDecoder(bytes.NewReader(file))
	d.KnownFields(true)
	var out []App
	if err := d.Decode(&out); err != nil {
		panic(err)
	}
	return out
}

// Find returns the app called name.
func Find(name string) (App, bool) {
	i := slices.IndexFunc(All, func(a App) bool { return a.Name == name })
	if i < 0 {
		return App{}, false
	}
	return All[i], true
}

func (a App) memory() int {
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

// Version is the tag of the main image, without what comes after the version.
func (a App) Version() string {
	_, tag := split(a.Parts[0].Image)
	v, _, _ := strings.Cut(strings.TrimPrefix(tag, "v"), "-")
	return v
}

// Info describes the app and says whether this machine can run it.
func (a App) Info(m Machine) api.ContainerApp {
	out := api.ContainerApp{Name: a.Name, Title: a.Title, Category: a.Category, About: a.About, Website: a.Website, License: a.License, Source: a.Source,
		After: a.After, Version: a.Version(), MemoryMb: a.memory(), Ports: a.Ports, Terms: []api.AppTerms{}, Settings: []api.AppSetting{}}
	for _, t := range a.Terms {
		out.Terms = append(out.Terms, api.AppTerms{Title: t.Title, Url: t.URL})
	}
	filled := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	for _, s := range a.Settings {
		out.Settings = append(out.Settings, api.AppSetting{Name: s.Name, Title: s.Title, Help: filled(s.Help), Placeholder: filled(s.Placeholder), Required: s.Required, Secret: s.Secret})
	}
	out.Problem = filled(m.problem(a))
	if need := int64(a.memory()) << 20; m.Memory > 0 && need > m.Memory/2 {
		out.Warning = model.Ptr(fmt.Sprintf("It may use up to %.1f GB of the %.1f GB of memory in this firewall", float64(need)/1e9, float64(m.Memory)/1e9))
	}
	return out
}

// Machine is what counts about the computer.
type Machine struct {
	Arch     string
	Features []string // of the processor
	Memory   int64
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
	// Seen reports whether a device uses an address.
	Seen func(netip.Addr) bool
	// Own is the IPv4 address that an interface of the firewall got from a server.
	Own func(iface string) netip.Addr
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
	values := map[string]string{"secret": secret()}
	if err := settings(a, r, values); err != nil {
		return out, err
	}
	name, err := freeName(*c, a, model.Str(r.Name))
	if err != nil {
		return out, err
	}
	for _, p := range a.Parts {
		if n := partName(name, p); s.HasData(n) {
			if uses(a, "secret") {
				return out, fmt.Errorf("data of an earlier container %s is still on this firewall, and has another password. Delete it first, or use another name", n)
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
		iface = network(c)
	}
	zone := zoneOf(*c, iface)
	free, err := addresses(model.Effective(*c), iface, want, len(a.Parts), s.Seen)
	if err != nil {
		return out, err
	}
	for i, p := range a.Parts {
		k := "address"
		if p.Name != "" {
			k += "/" + p.Name
		}
		values[k] = free[i].String()
	}
	list := slices.Clone(model.Containers(*c))
	for i, p := range a.Parts {
		x := api.Container{Name: partName(name, p), App: model.Ptr(a.ref(p)), Image: p.Image, Interface: iface, Address: free[i].String(), User: p.User, MemoryMb: &p.MemoryMb}
		if p.Name == "" {
			x.Description = &a.Title
		} else {
			x.Description = model.Ptr("Part of " + name)
		}
		if p.WaitFor != "" {
			x.WaitFor = model.Ptr(fill(p.WaitFor, values))
		}
		if len(p.Volumes) > 0 {
			x.Volumes = &p.Volumes
		}
		if len(p.Arguments) > 0 {
			x.Arguments = &p.Arguments
		}
		var env []api.ContainerSetting
		for _, k := range slices.Sorted(maps.Keys(p.Environment)) {
			if v := front.fill(a, p.Environment[k], values); v != "" {
				env = append(env, api.ContainerSetting{Name: k, Value: v})
			}
		}
		if env != nil {
			x.Environment = &env
		}
		list = append(list, x)
	}
	c.Containers = &list
	if err := open(c, a, name, free[0], zone, model.List(r.From), front); err != nil {
		return out, err
	}
	switch i := slices.IndexFunc(c.Zones, func(z api.Zone) bool { return z.Name == zone }); {
	case i < 0:
		out.Notes = append(out.Notes, "The bridge "+iface+" is in no zone, so nothing gets to the app or out of it. Add it to one.")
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
		if !slices.ContainsFunc(a.Settings, func(s Setting) bool { return s.Name == g.Name }) {
			return fmt.Errorf("%s has no setting %q", a.Title, g.Name)
		}
		values[g.Name] = strings.TrimSpace(g.Value)
	}
	for _, s := range a.Settings {
		if s.Required && values[s.Name] == "" {
			return fmt.Errorf("%s needs the setting %s: %s", a.Title, s.Name, s.Title)
		}
	}
	return nil
}

// freeName finds a name for which neither a container nor an object exists.
func freeName(c model.Config, a App, want string) (string, error) {
	taken := func(name string) string {
		for _, p := range a.Parts {
			n := partName(name, p)
			if !model.ContainerName(n) {
				return fmt.Sprintf("%q cannot be the name of a container. Use small letters, digits and dashes, starting with a letter", n)
			}
			if slices.ContainsFunc(model.Containers(c), func(x api.Container) bool { return x.Name == n }) {
				return fmt.Sprintf("there is already a container %s", n)
			}
		}
		for _, x := range c.Addresses {
			if x.Name == name || x.Name == name+frontSuffix {
				return fmt.Sprintf("there is already an address object %s", x.Name)
			}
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

// addresses finds free ones for n containers. The first is want, if given.
func addresses(c model.Config, iface, want string, n int, seen func(netip.Addr) bool) ([]netip.Addr, error) {
	i, ok := model.FindInterface(c, iface)
	if !ok || i.Type != api.InterfaceTypeBridge {
		return nil, fmt.Errorf("%q is not a bridge", iface)
	}
	return free(c, i, want, n, seen)
}

// free finds addresses in the network of i that nothing uses.
func free(c model.Config, i api.Interface, want string, n int, seen func(netip.Addr) bool) ([]netip.Addr, error) {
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
			if ipset.Contains(planned, a) || a == p.Addr() || used[a] || seen(a) || slices.ContainsFunc(pools, func(l pool) bool { return !a.Less(l.from) && !l.to.Less(a) }) {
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

// network returns the bridge for apps. It makes one in a zone of its own,
// which may use DNS and the internet, unless that exists already.
func network(c *model.Config) string {
	name := "apps"
	for n := 2; ; n++ {
		i, ok := model.FindInterface(*c, name)
		if ok && i.Type == api.InterfaceTypeBridge && i.Mode == api.InterfaceModeStatic && len(networks(i)) > 0 {
			return name
		}
		if !ok && !slices.ContainsFunc(c.Zones, func(z api.Zone) bool { return z.Name == name }) {
			break
		}
		name = fmt.Sprintf("apps-%d", n)
	}
	c.Interfaces = append(c.Interfaces, api.Interface{Name: name, Description: model.Ptr("Network for apps on this firewall"), Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic,
		Members: &[]string{}, Addresses: &[]string{freeNetwork(*c).String()}})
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
	for n := 50; n < 250; n++ {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(n), 1}), 24)
		if !slices.ContainsFunc(used, p.Overlaps) {
			return p
		}
	}
	return netip.MustParsePrefix("172.31.250.1/24")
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
		return errors.New("the bridge is in no zone, so no policy can let anybody reach the app")
	}
	c.Addresses = append(c.Addresses, api.Address{Name: name, Type: api.AddressTypeStatic, Description: &a.Title, Values: &[]string{to.String()}})
	var services []string
	for _, protocol := range []api.ServiceProtocol{api.ServiceProtocolTcp, api.ServiceProtocolUdp} {
		var ports []string
		for _, p := range a.Ports {
			if k, n, _ := strings.Cut(p, "/"); k == string(protocol) {
				ports = append(ports, n)
			}
		}
		if len(ports) > 0 {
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
		// Exceptions that somebody made before stay in force. Only a policy that
		// stops everything else would hide the new one.
		at := slices.IndexFunc(c.Policies, func(x api.Policy) bool {
			return x.From == z && x.To == zone && x.Action != api.PolicyActionAllow && len(model.List(x.Sources))+len(model.List(x.Users))+len(model.List(x.Destinations))+len(model.List(x.Services))+len(model.List(x.Apps))+len(model.List(x.Tags)) == 0
		})
		if at < 0 {
			at = len(c.Policies)
		}
		if front != nil && front.extra.IsValid() {
			// Before what is forwarded from all addresses, which takes this one too.
			if all := slices.IndexFunc(c.Policies, func(x api.Policy) bool {
				return x.From == z && x.SendTo != nil && len(model.List(x.Destinations)) == 0
			}); all >= 0 {
				at = min(at, all)
			}
		}
		c.Policies = slices.Insert(c.Policies, at, p)
	}
	return nil
}

// ErrNotInstalled is the answer for a container that is not the main one of an
// app.
var ErrNotInstalled = errors.New("there is no installed app with this name")

// parts returns the containers of the app whose main container is name, with
// what the catalogue says about each.
func parts(c model.Config, name string) (App, map[string]Part, error) {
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

var numbers = regexp.MustCompile(`\d+`)

// newer reports whether image is a later version of the same thing than old.
func newer(image, old string) bool {
	r1, t1 := split(image)
	r2, t2 := split(old)
	if r1 != r2 || t1 == t2 {
		return false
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
	list := slices.Clone(model.Containers(*c))
	found := false
	for i, x := range list {
		if p, ok := ps[x.Name]; ok && newer(p.Image, x.Image) {
			list[i].Image, found = p.Image, true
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

// Remove takes the app called name out of c, with what Install added for it
// alone.
func Remove(c *model.Config, name string) error {
	_, ps, err := parts(*c, name)
	if err != nil {
		return err
	}
	list := model.Containers(*c)
	address := list[slices.IndexFunc(list, func(x api.Container) bool { return x.Name == name })].Address
	c.Containers = model.Ptr(slices.DeleteFunc(slices.Clone(list), func(x api.Container) bool { _, ok := ps[x.Name]; return ok }))
	fronted := slices.ContainsFunc(c.Policies, func(p api.Policy) bool {
		return p.SendTo != nil && model.Str(p.SendTo.Address) == name && slices.Equal(model.List(p.Destinations), []string{name + frontSuffix})
	})
	c.Policies = slices.DeleteFunc(slices.Clone(c.Policies), func(p api.Policy) bool {
		return p.Name == p.From+"-to-"+name && (slices.Equal(model.List(p.Destinations), []string{name}) || p.SendTo != nil && model.Str(p.SendTo.Address) == name)
	})
	// Something that is still used shows as a new problem when it is gone.
	try := func(change func(*model.Config)) {
		next := *c
		change(&next)
		if len(model.Validate(next)) <= len(model.Validate(*c)) {
			*c = next
		}
	}
	if fronted {
		try(func(n *model.Config) { takeFront(n, name) })
	}
	try(func(n *model.Config) {
		n.Addresses = slices.DeleteFunc(slices.Clone(n.Addresses), func(x api.Address) bool {
			return x.Name == name && slices.Equal(model.List(x.Values), []string{address})
		})
	})
	for _, protocol := range []string{"-tcp", "-udp"} {
		try(func(n *model.Config) {
			n.Services = slices.DeleteFunc(slices.Clone(n.Services), func(x api.Service) bool { return x.Name == name+protocol })
		})
	}
	return nil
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
	web := a.Web
	if host, moved := forwardedAt(c, a, x, live); host != "" {
		values["address"] = host
		if moved {
			web = strings.ReplaceAll(web, "{address}:"+strconv.Itoa(webPort(a)), "{address}")
		}
	}
	if w := fill(web, values); strings.HasPrefix(w, "http://") || strings.HasPrefix(w, "https://") {
		s.Web = &w
	}
	for _, y := range model.Containers(c) {
		if p, ok := ps[y.Name]; ok && newer(p.Image, y.Image) {
			s.Newer = model.Ptr(a.Version())
		}
	}
}

// Allows returns which tags of an image a container of an app may have, or nil
// for a container that is not from the catalogue.
func Allows(x api.Container) func(tag string) bool {
	app, part, _ := strings.Cut(model.Str(x.App), "/")
	a, ok := Find(app)
	if !ok {
		return nil
	}
	for _, p := range a.Parts {
		if p.Name != part || p.Tags == "" {
			continue
		}
		if re, err := regexp.Compile("^(?:" + p.Tags + ")$"); err == nil {
			return re.MatchString
		}
	}
	return nil
}
