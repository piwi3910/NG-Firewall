package catalog

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipam"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func around() Surroundings {
	return Surroundings{Machine: Machine{Arch: "amd64", Features: []string{"avx", "avx2"}, Memory: 16 << 30},
		Seen: func(netip.Addr) bool { return false }, HasData: func(string) bool { return false }}
}

func request(a App) api.InstallRequest {
	var s []api.ContainerSetting
	for _, x := range a.Settings {
		s = append(s, api.ContainerSetting{Name: x.Name, Value: "https://vault.example.com"})
	}
	if a.System != nil && a.System.Login == "needed" {
		s = append(s, api.ContainerSetting{Name: settingPassword, Value: "only for tests"})
	}
	return api.InstallRequest{From: &[]string{"inside"}, Settings: &s, AcceptTerms: model.Ptr(true)}
}

func mustInstall(t *testing.T, c *model.Config, app string, r api.InstallRequest) Installed {
	t.Helper()
	a, ok := Find(app)
	if !ok {
		t.Fatalf("no app %s", app)
	}
	out, err := Install(c, a, r, around())
	if err != nil {
		t.Fatal(err)
	}
	if p := model.Validate(*c); len(p) > 0 {
		t.Fatalf("%s: %v", app, p)
	}
	return out
}

func TestEveryAppIsComplete(t *testing.T) {
	pinned := regexp.MustCompile(`^(docker\.io|ghcr\.io|quay\.io)/[^:]+:[^:@]+@sha256:[0-9a-f]{64}$`)
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	for _, a := range All() {
		if a.Title == "" || a.About == "" || a.License == "" || a.Source == "" || a.Website == "" || len(a.Ports) == 0 || a.System == nil && a.Parts[0].Name != "" {
			t.Errorf("%s misses something", a.Name)
		}
		if strings.Contains(a.License, "Proprietary") && len(a.Terms) == 0 {
			t.Errorf("%s has no terms to accept", a.Name)
		}
		for _, k := range model.KnownServices() {
			if k.Name == a.Name+"-tcp" || k.Name == a.Name+"-udp" {
				t.Errorf("installing %s takes the place of the known service %s", a.Name, k.Name)
			}
		}
		for _, p := range a.Parts {
			if !pinned.MatchString(p.Image) {
				t.Errorf("%s: the image %s can change by itself", a.Name, p.Image)
			}
			if p.MemoryMb == 0 {
				t.Errorf("%s has no limit for its memory", a.Name)
			}
		}
		out := mustInstall(t, &c, a.Name, request(a))
		if y := a.System; y != nil {
			for _, arch := range []string{"amd64", "arm64"} {
				if i := y.Images[arch]; !strings.HasPrefix(i.URL, "https://") {
					t.Errorf("%s: no image for %s", a.Name, arch)
				}
			}
			if y.Version == "" || y.Cpus == 0 || y.MemoryMb == 0 || y.DiskGb == 0 || !slices.Contains([]string{"needed", "optional", "none"}, y.Login) {
				t.Errorf("%s misses something of its machine", a.Name)
			}
		}
		// Such as a broker, which only programs use.
		if a.Web == "" && out.Web == "" {
			continue
		}
		if strings.ContainsAny(out.Web, "{}") || !strings.HasPrefix(out.Web, "http") {
			t.Errorf("%s opens at %q", a.Name, out.Web)
		}
	}
	for _, x := range model.Containers(c) {
		for _, e := range model.List(x.Environment) {
			if strings.ContainsAny(e.Value, "{}") || e.Value == "" {
				t.Errorf("%s: %s is %q", x.Name, e.Name, e.Value)
			}
		}
	}
	// All of them share one new network, which reaches the internet.
	if n := slices.IndexFunc(c.Interfaces, func(i api.Interface) bool { return i.Name == "apps-2" }); n >= 0 {
		t.Error("a second network was made")
	}
	if !slices.ContainsFunc(c.Policies, func(p api.Policy) bool {
		return p.From == "apps" && p.To == "outside" && p.Action == api.PolicyActionAllow
	}) {
		t.Error("apps do not reach the internet")
	}
}

func setting(l *[]api.ContainerSetting, name string) string {
	for _, e := range model.List(l) {
		if e.Name == name {
			return e.Value
		}
	}
	return ""
}

func TestPartsFindEachOther(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	out := mustInstall(t, &c, "unifi", api.InstallRequest{Name: model.Ptr("wifi"), From: &[]string{"inside"}, AcceptTerms: model.Ptr(true)})
	l := model.Containers(c)
	if len(l) != 1 || l[0].Name != "wifi" || len(model.Companions(l[0])) != 1 || model.Companions(l[0])[0].Name != "db" {
		t.Fatalf("containers: %+v", l)
	}
	db := model.Companions(l[0])[0]
	if setting(l[0].Environment, "MONGO_HOST") != "127.0.0.1" || *l[0].WaitFor != "127.0.0.1:27017" {
		t.Error("the app does not know its database")
	}
	if p := setting(l[0].Environment, "MONGO_PASS"); len(p) != 32 || p != setting(db.Environment, "MONGO_INITDB_ROOT_PASSWORD") {
		t.Errorf("password %q", p)
	}
	if out.Web != "https://"+out.Address+":8443" {
		t.Error(out.Web)
	}
	before := model.Clone(c)
	(*(*c.Containers)[0].Companions)[0].Image = "docker.io/library/mongo:8.0.1"
	var s api.ContainerStatus
	if Describe(&s, model.Containers(c)[0], model.Effective(c), nil); s.Newer == nil {
		t.Error("an old database is not noticed")
	}
	if err := Update(&c, "wifi"); err != nil || len(model.Diff(before, c)) > 0 {
		t.Errorf("update: %v %+v", err, model.Diff(before, c))
	}
	unifi, _ := Find("unifi")
	mongo := unifi.Parts[1].Image
	name, _, _ := strings.Cut(mongo, ":")
	for image, want := range map[string][2]any{mongo: {"", true}, name + ":8.0.1": {mongo, true}, strings.Split(mongo, "@")[0] + "@sha256:" + strings.Repeat("0", 64): {mongo, true},
		name + ":99.0.0": {"", true}, name + ":latest": {"", false}, "docker.io/me/mongo:8.0.1": {"", false}} {
		if next, known := Newest(l[0], "db", image); next != want[0] || known != want[1] {
			t.Errorf("%s: %q %v", image, next, known)
		}
	}

}

// Apps from before pods have a container for each part.
func TestEarlierPartsStay(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "unifi", api.InstallRequest{AcceptTerms: model.Ptr(true)})
	main := model.Containers(c)[0]
	db := model.Companions(main)[0]
	main.Companions, main.WaitFor = nil, model.Ptr("192.168.50.20:27017")
	c.Containers = &[]api.Container{main, {Name: "unifi-db", App: model.Ptr("unifi/db"), Image: "docker.io/library/mongo:8.0.1", Interface: main.Interface, Address: "192.168.50.20"}}
	if err := Update(&c, "unifi"); err != nil || model.Containers(c)[1].Image != db.Image {
		t.Errorf("update: %v %s", err, model.Containers(c)[1].Image)
	}
	if err := Remove(&c, "unifi"); err != nil || len(model.Containers(c)) != 0 {
		t.Errorf("remove: %v %+v", err, c.Containers)
	}
}

func TestAddressesComeFromThePlan(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	c.Subnets = &[]api.Subnet{{Name: "home", Prefix: "10.20.0.0/16"}, {Name: "servers", Prefix: "10.20.0.0/24"}}
	s := around()
	s.Plan = func(e model.Config) *ipam.Plan {
		return ipam.New(e, ipam.Own(e, ipam.Live{}), func(string) bool { return false })
	}
	a, _ := Find("ntfy")
	out, err := Install(&c, a, api.InstallRequest{From: &[]string{"inside"}}, s)
	if err != nil {
		t.Fatal(err)
	}
	if n := model.List(c.Subnets); len(n) != 3 || n[2].Name != "apps" || n[2].Prefix != "10.20.1.0/24" {
		t.Errorf("subnets: %+v", n)
	}
	if l := model.List(c.Allocations); len(l) != 1 || l[0].Name != "ntfy" || l[0].Address != out.Address || model.Containers(c)[0].Address != "ntfy" {
		t.Errorf("allocations: %+v, address %s", l, model.Containers(c)[0].Address)
	}
	// A container of one's own gets the next one.
	c.Containers = model.Ptr(append(model.Containers(c), api.Container{Name: "web", Image: "docker.io/library/nginx:1.29", Interface: "apps", Address: Auto}))
	if err := Assign(&c, s); err != nil || model.Containers(c)[1].Address != "web" {
		t.Fatalf("%v %+v", err, model.Containers(c)[1])
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Error(p)
	}
	if x, _ := netip.ParseAddr(out.Address); model.List(c.Allocations)[1].Address != x.Next().String() {
		t.Errorf("%+v", model.List(c.Allocations))
	}
	// What the central server keeps for others is not given away.
	c.Containers = model.Ptr(append(model.Containers(c), api.Container{Name: "more", Image: "x:1", Interface: "apps", Address: Auto}))
	c.Central = &api.Central{Role: model.Ptr(api.CentralRoleClient), Name: model.Ptr("dubai")}
	s.Plan = func(e model.Config) *ipam.Plan { return ipam.New(e, nil, func(string) bool { return true }) }
	if err := Assign(&c, s); err == nil || !strings.Contains(err.Error(), "central server") {
		t.Error(err)
	}
}

func TestPublish(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	c.Acme = &api.Acme{Email: model.Ptr("me@example.com"), AcceptTerms: model.Ptr(true)}
	c.Certificates = &[]api.Certificate{{Name: "home", Domains: []string{"wifi.example.com"}, Challenge: api.CertificateChallengeHttp, Zone: model.Ptr("outside")}}
	before := model.Clone(c)
	out := mustInstall(t, &c, "unifi", api.InstallRequest{AcceptTerms: model.Ptr(true),
		Publish: &api.PublishRequest{HostName: "wifi.example.com", Certificate: model.Ptr("home"), From: []string{"inside", "outside"}}})
	if out.Web != "https://wifi.example.com" {
		t.Error(out.Web)
	}
	e := model.Effective(c)
	l := model.List(e.PublishedServices)
	if len(l) != 2 || l[0].Servers[0].Address != "unifi" || l[0].Servers[0].Port != 8443 || model.Str((*string)(l[0].ServerTls)) != "no-verify" {
		t.Fatalf("%+v", l)
	}
	// Inside it has an address of its own, and the name leads there.
	if a := model.Str(l[0].Address); a == "" || a == out.Address || model.Str(l[1].Address) != "" || !slices.ContainsFunc(model.List(e.Dns.Hosts), func(h api.DnsHost) bool { return h.Name == "wifi.example.com" && h.Address == a }) {
		t.Errorf("inside at %q, hosts %+v", a, model.List(e.Dns.Hosts))
	}
	// Nothing else is open.
	if slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return p.Name == "outside-to-unifi" }) {
		t.Error("the internet reaches the app itself")
	}
	// A zone that got another name by now changes nothing about that.
	next := model.Clone(c)
	next, _ = model.Rename(next, []model.Renamed{{Collection: "zones", From: "inside", To: "lan"}})
	if err := Remove(&next, "unifi"); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(next.Policies, func(p api.Policy) bool { return strings.Contains(p.Name, "unifi") }) {
		t.Errorf("left: %+v", next.Policies)
	}
	unifi, _ := Find("unifi")
	taken := model.Clone(before)
	taken.Dns.Hosts = &[]api.DnsHost{{Name: "wifi.example.com", Address: "192.168.1.9"}}
	if _, err := Install(&taken, unifi, api.InstallRequest{AcceptTerms: model.Ptr(true), Publish: &api.PublishRequest{HostName: "wifi.example.com", From: []string{"inside"}}}, around()); err == nil || !strings.Contains(err.Error(), "leads to 192.168.1.9 already") {
		t.Error(err)
	}
	if err := Remove(&c, "unifi"); err != nil {
		t.Fatal(err)
	}
	if d := model.Diff(before, c); slices.ContainsFunc(d, func(x api.Change) bool {
		return strings.Contains(strings.Join(x.Path, "."), "unifi") || strings.Contains(strings.Join(x.Path, "."), "wifi")
	}) {
		t.Errorf("left: %+v", d)
	}
	for _, a := range All() {
		if _, _, err := a.web(); err != nil && a.Web != "" {
			t.Errorf("%s cannot be published: %v", a.Name, err)
		}
	}
}

func TestRemoveLeavesNothingButWhatIsUsed(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "ntfy", api.InstallRequest{})
	before := model.Clone(c)
	mustInstall(t, &c, "unifi", api.InstallRequest{From: &[]string{"inside"}, AcceptTerms: model.Ptr(true)})
	other := model.Clone(c)
	if err := Remove(&c, "unifi-db"); err != ErrNotInstalled {
		t.Errorf("removing a part: %v", err)
	}
	if err := Remove(&c, "unifi"); err != nil {
		t.Fatal(err)
	}
	if d := model.Diff(before, c); len(d) > 0 {
		t.Errorf("left: %+v", d)
	}
	other.Policies = append(other.Policies, api.Policy{Name: "mine", From: "apps", To: "inside", Action: api.PolicyActionDeny, Sources: &[]string{"unifi"}})
	if err := Remove(&other, "unifi"); err != nil {
		t.Fatal(err)
	}
	if p := model.Validate(other); len(p) > 0 {
		t.Errorf("a policy lost its object: %v", p)
	}
}

func TestUpdate(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "ntfy", api.InstallRequest{})
	if err := Update(&c, "ntfy"); err == nil {
		t.Error("the same version counts as newer")
	}
	x := &(*c.Containers)[0]
	now := x.Image
	x.Image = "docker.io/binwiederhier/ntfy:v2.9.0"
	var s api.ContainerStatus
	if Describe(&s, *x, c, nil); s.Newer == nil || *s.Web != "http://"+x.Address {
		t.Errorf("%+v", s)
	}
	if err := Update(&c, "ntfy"); err != nil || (*c.Containers)[0].Image != now {
		t.Errorf("%v %s", err, (*c.Containers)[0].Image)
	}
	// The same version, built again.
	x = &(*c.Containers)[0]
	x.Image = strings.Split(now, "@")[0] + "@sha256:" + strings.Repeat("0", 64)
	s = api.ContainerStatus{}
	if Describe(&s, *x, c, nil); s.Newer == nil || !strings.HasPrefix(*s.Newer, "newer build of ") {
		t.Errorf("%+v", s)
	}
	if err := Update(&c, "ntfy"); err != nil || (*c.Containers)[0].Image != now {
		t.Errorf("%v %s", err, (*c.Containers)[0].Image)
	}
	for _, own := range []string{"docker.io/binwiederhier/ntfy:v99.0.0", "docker.io/binwiederhier/ntfy:latest", "docker.io/me/ntfy:v1.0.0"} {
		(*c.Containers)[0].Image = own
		if err := Update(&c, "ntfy"); err == nil {
			t.Errorf("%s was replaced", own)
		}
	}
}

func device(iface, address string) func(string, netip.Addr) string {
	return func(i string, a netip.Addr) string {
		if i == iface && a.String() == address {
			return "cc:7b:00:00:00:09"
		}
		return ""
	}
}

func TestInstallRefuses(t *testing.T) {
	for want, f := range map[string]func(*model.Config, *api.InstallRequest, *Surroundings){
		"accept the terms": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) { r.AcceptTerms = nil },
		"with AVX":         func(_ *model.Config, _ *api.InstallRequest, s *Surroundings) { s.Features = nil },
		"another password": func(_ *model.Config, _ *api.InstallRequest, s *Surroundings) {
			s.HasData = func(n string) bool { return n == "unifi" }
		},
		"no interface \"eth9\"": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) { r.Interface = model.Ptr("eth9") },
		"from a router":         func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) { r.Interface = model.Ptr("eth0") },
		"leave this zone out": func(c *model.Config, r *api.InstallRequest, _ *Surroundings) {
			network(c, around())
			r.FirewallAddress, r.From = model.Ptr(true), &[]string{"apps"}
		},
		"192.168.1.60 is already in use": func(_ *model.Config, r *api.InstallRequest, s *Surroundings) {
			r.Interface, r.Address = model.Ptr("eth1"), model.Ptr("192.168.1.60")
			s.Seen = func(a netip.Addr) bool { return a.String() == "192.168.1.60" }
		},
		"by the device with the hardware address cc:7b:00:00:00:09": func(_ *model.Config, r *api.InstallRequest, s *Surroundings) {
			r.Interface, r.Address = model.Ptr("eth1"), model.Ptr("192.168.1.60")
			s.Device = device("eth1", "192.168.1.60")
		},
		"zones that may open it": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) { r.FirewallAddress = model.Ptr(true) },
		"not both": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) {
			r.FirewallAddress, r.Interface, r.From = model.Ptr(true), model.Ptr("eth1"), &[]string{"inside"}
		},
		"DHCP server hands out": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) {
			r.Interface, r.Address = model.Ptr("eth1"), model.Ptr("192.168.1.150")
		},
		"already in use": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) {
			r.Interface, r.Address = model.Ptr("eth1"), model.Ptr("192.168.1.1")
		},
		"cannot be used": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) {
			r.Interface, r.Address = model.Ptr("eth1"), model.Ptr("192.168.9.9")
		},
		"no zone \"nowhere\"": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) { r.From = &[]string{"nowhere"} },
		"cannot be the name":  func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) { r.Name = model.Ptr("Wi Fi") },
		"no setting": func(_ *model.Config, r *api.InstallRequest, _ *Surroundings) {
			r.Settings = &[]api.ContainerSetting{{Name: "X"}}
		},
	} {
		c := engine.FirstConfig([]string{"eth0", "eth1"})
		r, s := api.InstallRequest{AcceptTerms: model.Ptr(true)}, around()
		f(&c, &r, &s)
		a, _ := Find("unifi")
		if _, err := Install(&c, a, r, s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

func TestAddressesInUseAreLeftAlone(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	c.Interfaces[1].Mode, c.Interfaces[1].Addresses, c.Interfaces[1].PrefixFrom = api.InterfaceModeNone, nil, nil
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "lan", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Members: &[]string{"eth1"}, Addresses: &[]string{"192.168.1.1/24"}})
	c.Zones[1].Interfaces = []string{"lan"}
	c.Dhcp = []api.DhcpServer{{Interface: "lan", Start: "192.168.1.11", End: "192.168.1.249"}}
	s := around()
	s.Seen = func(a netip.Addr) bool { return a.String() == "192.168.1.10" }
	s.Device = device("lan", "192.168.1.250")
	a, _ := Find("ntfy")
	out, err := Install(&c, a, api.InstallRequest{Interface: model.Ptr("lan"), From: &[]string{"inside"}}, s)
	if err != nil || out.Address != "192.168.1.251" {
		t.Errorf("%+v %v", out, err)
	}
	// Its zone is that of the devices, so nothing has to be allowed.
	if len(c.Policies) != 1 || len(c.Addresses) != 0 {
		t.Errorf("%+v", c.Policies)
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Error(p)
	}
}

func TestNewPolicyComesBeforeOneThatStopsAll(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "ntfy", api.InstallRequest{})
	c.Policies = append(c.Policies,
		api.Policy{Name: "not-ssh", From: "inside", To: "apps", Action: api.PolicyActionDeny, Services: &[]string{"ssh"}},
		api.Policy{Name: "nothing", From: "inside", To: "apps", Action: api.PolicyActionDeny})
	mustInstall(t, &c, "librespeed", api.InstallRequest{From: &[]string{"inside"}})
	var names []string
	for _, p := range c.Policies {
		names = append(names, p.Name)
	}
	if got := strings.Join(names, " "); !strings.HasSuffix(got, "not-ssh inside-to-librespeed nothing") {
		t.Error(got)
	}
}

func forwards(c model.Config) []string {
	var out []string
	for _, d := range model.Effective(c).DestinationNat {
		ports, _ := model.ForwardPorts(model.Effective(c), d)
		out = append(out, d.From+" "+model.Str(d.Address)+" "+string(d.Protocol)+" "+strings.Join(ports, ",")+" > "+d.Target+" "+model.Str(d.TargetPort))
	}
	return out
}

func webOf(c model.Config, name string, live func(string) netip.Addr) string {
	e := model.Effective(c)
	var s api.ContainerStatus
	for _, x := range model.Containers(e) {
		if x.Name == name {
			Describe(&s, x, e, live)
		}
	}
	return model.Str(s.Web)
}

func TestAtTheAddressOfTheFirewall(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "librespeed", api.InstallRequest{})
	before := model.Clone(c)
	here := api.InstallRequest{FirewallAddress: model.Ptr(true), From: &[]string{"inside"}, AcceptTerms: model.Ptr(true)}
	out := mustInstall(t, &c, "unifi", here)
	app := model.Containers(model.Effective(c))[1].Address
	if out.Web != "https://192.168.1.1:8443" || out.Address != "192.168.1.1" || webOf(c, "unifi", nil) != out.Web {
		t.Errorf("%+v, %s", out, webOf(c, "unifi", nil))
	}
	if got := forwards(c); !slices.Equal(got, []string{"inside  tcp 8443,8080,6789,8843,8880 > " + app + " ", "inside  udp 3478,10001 > " + app + " "}) {
		t.Errorf("%q", got)
	}
	// The next one with a port that is taken gets another.
	ntfy := mustInstall(t, &c, "ntfy", here)
	again := here
	again.Name = model.Ptr("more")
	more := mustInstall(t, &c, "ntfy", again)
	if ntfy.Web != "http://192.168.1.1" || more.Web != "http://192.168.1.1:8081" || webOf(c, "more", nil) != more.Web || !strings.Contains(more.Notes[0], "inside-to-ntfy") {
		t.Errorf("%+v %+v %s", ntfy, more, webOf(c, "more", nil))
	}
	last := model.Containers(c)[len(model.Containers(c))-1]
	if i := slices.IndexFunc(*last.Environment, func(e api.ContainerSetting) bool { return e.Name == "NTFY_BASE_URL" }); (*last.Environment)[i].Value != more.Web {
		t.Errorf("the app thinks it is at %s", (*last.Environment)[i].Value)
	}
	a, _ := Find("unifi")
	here.Name = model.Ptr("second")
	if _, err := Install(model.Ptr(model.Clone(c)), a, here, around()); err == nil || !strings.Contains(err.Error(), "already used by the policy inside-to-unifi") {
		t.Error(err)
	}
	for _, n := range []string{"unifi", "ntfy", "more"} {
		if err := Remove(&c, n); err != nil {
			t.Fatal(err)
		}
	}
	if d := model.Diff(before, c); len(d) > 0 {
		t.Errorf("left: %+v", d)
	}
}

func TestAtAnAddressOfItsOwn(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"}) // eth0 gets its address with DHCP
	mustInstall(t, &c, "librespeed", api.InstallRequest{})
	before := model.Clone(c)
	lan := mustInstall(t, &c, "ntfy", api.InstallRequest{Interface: model.Ptr("eth1")})
	if i, _ := model.FindInterface(c, "eth1"); lan.Web != "http://192.168.1.10" || model.List(i.Addresses)[len(*i.Addresses)-1] != "192.168.1.10/32" || model.FirstIPv4(i).String() != "192.168.1.1" {
		t.Errorf("%+v %v", lan, i.Addresses)
	}
	wan := mustInstall(t, &c, "ntfy", api.InstallRequest{Interface: model.Ptr("eth0"), Address: model.Ptr("192.168.10.50"), From: &[]string{"outside", "inside"}, Name: model.Ptr("other")})
	if wan.Web != "http://192.168.10.50" || webOf(c, "other", nil) != wan.Web {
		t.Errorf("%+v %s", wan, webOf(c, "other", nil))
	}
	if got := forwards(c); len(got) != 3 || !strings.HasPrefix(got[1], "outside 192.168.10.50 tcp 80 > ") || !strings.HasPrefix(got[2], "inside 192.168.10.50 tcp 80 > ") {
		t.Errorf("%q", got)
	}
	// Apps at the address of the firewall leave such an address alone, whichever came first.
	for _, r := range []api.InstallRequest{{Name: model.Ptr("all"), FirewallAddress: model.Ptr(true), From: &[]string{"inside"}}, {Name: model.Ptr("late"), Interface: model.Ptr("eth1")}} {
		d := model.Clone(c)
		if first := mustInstall(t, &d, "ntfy", r); strings.Count(first.Web, ":") != 1 {
			t.Errorf("another port without need: %s", first.Web)
		}
		if *r.Name == "all" {
			r = api.InstallRequest{Name: model.Ptr("late"), Interface: model.Ptr("eth1")}
			late := mustInstall(t, &d, "ntfy", r)
			got := forwards(d)
			at := func(part string) int {
				return slices.IndexFunc(got, func(s string) bool { return strings.HasPrefix(s, part) })
			}
			if late.Web != "http://192.168.1.11" || at("inside 192.168.1.11 tcp 80") > at("inside  tcp 80") {
				t.Errorf("%s %q", late.Web, got)
			}
		}
	}
	// It can also be reached at the address that came from the router.
	live := func(string) netip.Addr { return netip.MustParseAddr("192.168.10.212") }
	s := around()
	s.Own = live
	a, _ := Find("uptime-kuma")
	up, err := Install(&c, a, api.InstallRequest{FirewallAddress: model.Ptr(true), From: &[]string{"outside"}}, s)
	if err != nil || up.Web != "http://192.168.10.212:3001" || webOf(c, "uptime-kuma", live) != up.Web {
		t.Errorf("%+v %v", up, err)
	}
	for _, n := range []string{"ntfy", "other", "uptime-kuma"} {
		if err := Remove(&c, n); err != nil {
			t.Fatal(err)
		}
	}
	if d := model.Diff(before, c); len(d) > 0 {
		t.Errorf("left: %+v", d)
	}
}

func TestFrontLeavesOthersAlone(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "ntfy", api.InstallRequest{})
	// Somebody's own object, whose name only looks like ours.
	c.Addresses = append(c.Addresses, api.Address{Name: "ntfy-front", Type: api.AddressTypeStatic, Values: &[]string{"192.168.1.70"}})
	c.Interfaces[1].Addresses = model.Ptr(append(slices.Clone(*c.Interfaces[1].Addresses), "192.168.1.70/32"))
	if err := Remove(&c, "ntfy"); err != nil {
		t.Fatal(err)
	}
	if len(c.Addresses) != 1 || !slices.Contains(*c.Interfaces[1].Addresses, "192.168.1.70/32") {
		t.Errorf("gone: %+v %v", c.Addresses, *c.Interfaces[1].Addresses)
	}
	if out := mustInstall(t, &c, "ntfy", api.InstallRequest{Interface: model.Ptr("eth1")}); out.Name != "ntfy-2" {
		t.Error(out.Name)
	}

	// A forward of another port, or of IPv6, says nothing about the web page.
	c = engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "unifi", api.InstallRequest{AcceptTerms: model.Ptr(true)})
	x := model.Containers(model.Effective(c))[0]
	c.Services = append(c.Services, api.Service{Name: "inform", Protocol: api.ServiceProtocolTcp, Ports: &[]string{"8080"}})
	c.Policies = append(c.Policies, api.Policy{Name: "inform", From: "inside", To: "apps", Action: api.PolicyActionAllow, Services: &[]string{"inform"}, SendTo: &api.SendTo{Address: &x.Address}},
		api.Policy{Name: "six", From: "inside", To: "apps", Action: api.PolicyActionAllow, Services: &[]string{"http"}, SendTo: &api.SendTo{Address: model.Ptr("fd00::5")}})
	if w := webOf(c, "unifi", nil); w != "https://"+x.Address+":8443" {
		t.Error(w)
	}
	if out := mustInstall(t, &c, "ntfy", api.InstallRequest{FirewallAddress: model.Ptr(true), From: &[]string{"inside"}}); out.Web != "http://192.168.1.1" {
		t.Error(out.Web)
	}
}

func TestBridgeWithAPlannedAddress(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	c.Subnets = &[]api.Subnet{{Name: "home", Prefix: "192.168.60.0/24"}}
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "lan", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Members: &[]string{}, Addresses: &[]string{"home"}})
	mustInstall(t, &c, "ntfy", api.InstallRequest{Interface: model.Ptr("lan")})
	if x := model.Containers(c)[0]; x.Interface != "lan" || len(forwards(c)) != 0 {
		t.Errorf("%+v %q", x, forwards(c))
	}
}

func TestMachineGetsAFreeAddress(t *testing.T) {
	c := model.Config{
		Interfaces:      []api.Interface{{Name: "apps", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.50.1/24"}}},
		Containers:      &[]api.Container{{Name: "web", Image: "x:1", Interface: "apps", Address: "auto"}},
		VirtualMachines: &[]api.VirtualMachine{{Name: "debian", Interface: "apps", Address: "auto"}, {Name: "fedora", Interface: "apps", Address: "auto"}},
	}
	if err := Assign(&c, around()); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range []string{model.Containers(c)[0].Address, model.Machines(c)[0].Address, model.Machines(c)[1].Address} {
		if seen[a] || !strings.HasPrefix(a, "192.168.50.") || a == "192.168.50.1" {
			t.Errorf("%q twice or wrong", a)
		}
		seen[a] = true
	}
}

func TestSystems(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	before := model.Clone(c)
	with := func(l ...string) *[]api.ContainerSetting {
		var s []api.ContainerSetting
		for i := 0; i < len(l); i += 2 {
			s = append(s, api.ContainerSetting{Name: l[i], Value: l[i+1]})
		}
		return &s
	}
	a, _ := Find("debian")
	for want, r := range map[string]api.InstallRequest{
		"nobody can sign in": {}, "MEMORY_MB must be a number": {Settings: with("PASSWORD", "x", "MEMORY_MB", "much")}, "no setting": {Settings: with("COLOUR", "red")},
	} {
		if _, err := Install(&c, a, r, around()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	without := around()
	without.NoMachines = "The processor cannot do it"
	if _, err := Install(&c, a, api.InstallRequest{Settings: with("PASSWORD", "x")}, without); err == nil || a.Info(without.Machine).Problem == nil {
		t.Error("it is offered without virtualization")
	}
	c = model.Clone(before)
	out := mustInstall(t, &c, "debian", api.InstallRequest{From: &[]string{"inside"}, Settings: with("SSH_KEY", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGZvb2Jhcg== me\n", "DISK_GB", "30")})
	l := model.Machines(c)
	if len(l) != 1 || l[0].Address == "" || out.Address != model.Machines(model.Effective(c))[0].Address || *l[0].Login != "admin" || *l[0].DiskGb != 30 || l[0].Password != nil || len(*l[0].SshKeys) != 1 || *l[0].Cpus != 2 {
		t.Errorf("%+v", l)
	}
	if len(model.Containers(c)) > 0 {
		t.Error("there is a container")
	}
	if !slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return p.Name == "inside-to-debian" }) {
		t.Error("nobody reaches it")
	}
	if err := Update(&c, "debian"); err == nil {
		t.Error("the catalogue updates a system")
	}
	other := model.Clone(c)
	if _, err := Install(&other, a, api.InstallRequest{Settings: with("PASSWORD", "x"), Publish: &api.PublishRequest{HostName: "a.example.com", From: []string{"inside"}}}, around()); err == nil {
		t.Error("SSH is published as a web page")
	}
	if err := Remove(&c, "debian"); err != nil {
		t.Fatal(err)
	}
	if len(model.Machines(c)) > 0 || named(c, "debian") || slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return p.Name == "inside-to-debian" }) {
		t.Errorf("left: %+v", model.Diff(before, c))
	}

	// UniFi is a device in the network of a port, with its whole address and no policy.
	a, _ = Find("unifi-os")
	if _, err := Install(&c, a, api.InstallRequest{FirewallAddress: model.Ptr(true), From: &[]string{"inside"}, AcceptTerms: model.Ptr(true)}, around()); err == nil {
		t.Error("a machine is at the address of the firewall")
	}
	if _, err := Install(&c, a, api.InstallRequest{Interface: model.Ptr("eth0"), AcceptTerms: model.Ptr(true)}, around()); err == nil || !strings.Contains(err.Error(), "from a router") {
		t.Errorf("an address that the router may give to others: %v", err)
	}
	policies := len(c.Policies)
	out = mustInstall(t, &c, "unifi-os", api.InstallRequest{Interface: model.Ptr("eth1"), Address: model.Ptr("192.168.1.14"), From: &[]string{"inside"}, AcceptTerms: model.Ptr(true)})
	if len(c.Policies) != policies || len(model.List(c.Interfaces[1].Addresses)) != 1 {
		t.Errorf("the firewall forwards to it: %+v", c.Policies)
	}
	x := model.Machines(model.Effective(c))[0]
	s := api.VirtualMachineStatus{}
	DescribeMachine(&s, x, model.Effective(c), nil)
	if out.Web != "https://192.168.1.14" || model.Str(s.Web) != out.Web || x.Login != nil {
		t.Errorf("it opens at %q and %q", out.Web, model.Str(s.Web))
	}
	if !strings.Contains(*x.Setup, "${") && !strings.Contains(*x.Setup, "$url") || strings.Contains(*x.Setup, "{address}") {
		t.Error("the setup was changed")
	}
}
