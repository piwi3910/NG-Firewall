package incident

import (
	"slices"
	"strings"
)

// Graph says what needs what, such as a VLAN its port, and a device the switch
// that it is connected to.
type Graph struct {
	// Needs has for each thing the ones that it does not work without.
	Needs map[string][]string
	// Names is how people call them, when that is not their own name.
	Names map[string]string
	// Devices finds a device by its addresses and names, in lower case.
	Devices map[string]string
	// Known has the names of all things of a kind, for the kinds that are complete.
	Known map[string][]string
}

// gone reports whether somebody deleted a thing, so that nothing will say that its
// trouble is over.
func (g Graph) gone(x string) bool {
	kind, name, _ := strings.Cut(x, ":")
	names, ok := g.Known[kind]
	return ok && !slices.Contains(names, name)
}

// far limits how long a way from one thing to another may be.
const far = 6

// Need notes that a does not work without b.
func (g *Graph) Need(a, b string) {
	if g.Needs == nil {
		g.Needs = map[string][]string{}
	}
	if a != b && !slices.Contains(g.Needs[a], b) {
		g.Needs[a] = append(g.Needs[a], b)
	}
}

// above lists everything that x needs, with how many steps away it is.
func (g Graph) above(x string) map[string]int {
	out, next := map[string]int{}, []string{x}
	for d := 1; d <= far && len(next) > 0; d++ {
		var more []string
		for _, n := range next {
			for _, y := range g.Needs[n] {
				if _, seen := out[y]; !seen && y != x {
					out[y] = d
					more = append(more, y)
				}
			}
		}
		next = more
	}
	if _, ok := out[Machine]; !ok && strings.HasPrefix(x, onService+":") {
		out[Machine] = far // each runs here
	}
	return out
}

// related reports whether one of the two needs the other.
func (g Graph) related(a, b string) bool {
	if a == b {
		return true
	}
	if _, ok := g.above(a)[b]; ok {
		return true
	}
	_, ok := g.above(b)[a]
	return ok
}

// shared returns the nearest thing that both need. The firewall itself does not
// count, because everything needs it.
func (g Graph) shared(a, b string) string {
	x, y := g.above(a), g.above(b)
	best, most := "", 0
	for k, d := range x {
		e, ok := y[k]
		if !ok || k == Machine {
			continue
		}
		if n := d + e; best == "" || n < most || n == most && k < best {
			best, most = k, n
		}
	}
	return best
}

// device finds the one that an event names.
func (g Graph) device(name string) string {
	if d := g.Devices[strings.ToLower(name)]; d != "" {
		return d
	}
	return On(onDevice, name)
}

// kinds of things, as people read them.
var words = map[string]string{
	onInterface: "Interface", onLine: "SD-WAN line", onSite: "Site", onMonitor: "Monitor", onDevice: "Device", onEquipment: "Switch or access point", onService: "Service",
	onBalancer: "Load balancer", onModule: "Module", onContainer: "Container", onCertificate: "Certificate", onSource: "Time source", onBackup: "Backup", onMember: "Cluster member", onFirewall: "Managed firewall",
}

// Say gives the name of a thing for people.
func (g Graph) Say(x string) string {
	switch x {
	case Internet:
		return "Internet access"
	case Machine:
		return "This firewall"
	}
	kind, name, _ := strings.Cut(x, ":")
	if n := g.Names[x]; n != "" {
		name = n
	}
	if w := words[kind]; w != "" {
		return w + " " + name
	}
	return name
}
