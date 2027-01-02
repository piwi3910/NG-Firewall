package model

import (
	_ "embed"
	"slices"
	"strings"
	"sync"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

//go:embed services.txt
var serviceTable string

// KnownService is a service that comes with the firewall.
type KnownService struct {
	api.Service
	Title    string
	Category string
	PartOf   string // the service that this is one protocol of
}

// ServiceCategories with their titles, in the order of the menus.
var ServiceCategories = []struct{ Name, Title string }{
	{"web", "Web"}, {"network", "Network"}, {"remote-access", "Remote access"}, {"mail", "Mail"},
	{"files", "Files and storage"}, {"directory", "Sign-in and directories"}, {"vpn", "VPN and tunnels"},
	{"calls", "Calls, meetings and chat"}, {"printing", "Printing"}, {"databases", "Databases"},
	{"messages", "Message queues"}, {"monitoring", "Logs and monitoring"}, {"servers", "Servers and containers"},
	{"home", "Home and media"}, {"industry", "Industry and buildings"}, {"games", "Games"},
}

// KnownServices lists the services of services.txt. Their ports are nowhere in
// the configuration, so a new version of the firewall can bring more.
var KnownServices = sync.OnceValue(func() []KnownService {
	var out []KnownService
	for line := range strings.Lines(serviceTable) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "|")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		k := KnownService{Service: api.Service{Name: f[0], Description: &f[1]}, Title: f[1], Category: f[2]}
		if members, ok := strings.CutPrefix(f[3], "group "); ok {
			k.Protocol, k.Members = api.ServiceProtocolGroup, Ptr(strings.Fields(members))
			out = append(out, k)
			continue
		}
		var parts []KnownService
		for _, p := range strings.Split(f[3], ";") {
			protocol, ports, _ := strings.Cut(strings.TrimSpace(p), " ")
			x := k
			x.Protocol = api.ServiceProtocol(protocol)
			if ports != "" {
				l := strings.Split(ports, ",")
				for i := range l {
					l[i] = strings.TrimSpace(l[i])
				}
				x.Ports = &l
			}
			parts = append(parts, x)
		}
		if len(parts) == 1 {
			out = append(out, parts[0])
			continue
		}
		var names []string
		for i := range parts {
			parts[i].Name = k.Name + "-" + string(parts[i].Protocol)
			parts[i].PartOf = k.Name
			parts[i].Title += ", only " + strings.ToUpper(string(parts[i].Protocol))
			parts[i].Description = &parts[i].Title
			names = append(names, parts[i].Name)
		}
		k.Protocol, k.Members = api.ServiceProtocolGroup, &names
		out = append(append(out, k), parts...)
	}
	return out
})

// withServices adds the known services to those of c. One of c with the same
// name takes the place of the known one, also in groups.
func withServices(c Config) Config {
	own := map[string]bool{}
	for _, s := range c.Services {
		own[s.Name] = true
	}
	c.Services = slices.Clone(c.Services)
	for _, k := range KnownServices() {
		if !own[k.Name] {
			c.Services = append(c.Services, k.Service)
		}
	}
	return c
}
