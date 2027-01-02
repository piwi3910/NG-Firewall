package update

import (
	"cmp"
	"encoding/json"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const announcedParts = "announced-parts.json"

var moduleTitles = map[string]string{
	"platform":   "Kubernetes for modules (K3s)",
	"ips":        "Intrusion prevention (Suricata)",
	"antivirus":  "Malware scanning (ClamAV)",
	"dns-filter": "DNS filter (Nexora)",
	"ai-gateway": "AI gateway (Fast LLM Proxy)",
	"backup":     "VM and pod backup (Velero)",
}

// ModuleTitle returns what people call a module.
func ModuleTitle(name string) string { return cmp.Or(moduleTitles[name], name) }

// programOf returns the version of what runs in an installed module.
func programOf(module string) string {
	var x struct {
		Version string `json:"version"`
	}
	b, err := os.ReadFile(filepath.Join("/usr/share/kvguard/modules", module+".json"))
	if err == nil {
		_ = json.Unmarshal(b, &x) // without it, the version of the package has to do
	}
	return x.Version
}

// moduleVersion names a version of a module by its program and its package. Nexora's
// own version is a commit, which does not say what is newer, and a module that only
// gets newer parts of Debian keeps the version of its program.
func moduleVersion(program, pkg string) string {
	if program == "" || program == pkg {
		return pkg
	}
	return program + " (" + pkg + ")"
}

// debian returns what is known about newer parts of Debian for the running system.
func (m *Manager) debian() Debian {
	if d := readDebian(); d.System == m.system {
		return d
	}
	return Debian{}
}

// parts lists everything that has updates of its own. The lock is held.
func (m *Manager) parts(s State, d Debian) []api.UpdatePart {
	firewall := api.UpdatePart{Kind: api.UpdatePartKindFirewall, Name: "firewall", Title: "Kuvryn Guard", Version: s.version(m.system), Error: optional(m.checkError)}
	if !m.checked.IsZero() {
		firewall.Checked = &m.checked
	}
	ready := s.ready(m.system)
	if ready != nil && ready.Version != firewall.Version {
		firewall.Ready = &ready.Version
	}
	if x := m.online; x != nil && m.newest(x.Manifest) {
		firewall.Newer, firewall.Notes, firewall.Restart = &x.Version, optional(x.Notes), optional(x.Restart())
		firewall.Size = model.Ptr(x.Size())
		if x.secures {
			firewall.Security = model.Ptr(true)
		}
	}
	base := api.UpdatePart{Kind: api.UpdatePartKindBaseOs, Name: "base-os", Title: "Base OS (Debian and the kernel)", Version: baseVersion(), Error: optional(d.Error)}
	if !d.Checked.IsZero() {
		base.Checked = &d.Checked
	}
	if ready != nil && len(ready.Debian) > 0 {
		base.Ready = model.Ptr(packages(len(ready.Debian)))
	}
	if l := d.besides(ready); len(l) > 0 {
		base.Newer, base.Restart, base.Size = model.Ptr(packages(len(l))), model.Ptr("Parts of Debian are used after a restart"), &d.Bytes
		all := make([]api.UpdatePackage, len(l))
		for i, p := range l {
			all[i] = api.UpdatePackage{Name: p.Name, From: optional(p.From), To: p.To}
			if p.Security {
				all[i].Security, base.Security = model.Ptr(true), model.Ptr(true)
			}
		}
		base.Packages = &all
	}
	out := []api.UpdatePart{firewall, base}
	for _, name := range slices.Sorted(maps.Keys(m.modules)) {
		p := api.UpdatePart{Kind: api.UpdatePartKindModule, Name: name, Title: ModuleTitle(name), Version: moduleVersion(programOf(name), m.modules[name]), Checked: firewall.Checked}
		if x := m.newModule(name); x != nil {
			p.Newer, p.Notes, p.Size = model.Ptr(moduleVersion(x.Program, x.Version)), optional(x.Notes), model.Ptr(x.Size())
			if x.Security() {
				p.Security = model.Ptr(true)
			}
		}
		out = append(out, p)
	}
	return append(out, m.containers...)
}

func packages(n int) string {
	if n == 1 {
		return "1 package"
	}
	return strconv.Itoa(n) + " packages"
}

// tell announces what is new, each once. The file remembers it, because an update
// starts this program again.
func (m *Manager) tell() {
	if m.system == "" {
		return
	}
	file := filepath.Join(Dir, announcedParts)
	told := map[string]string{}
	_ = store.ReadJSON(file, &told) // there is none at first
	s, err := readState()
	if err != nil {
		return
	}
	if !m.tellNew(s, m.debian(), told) {
		return
	}
	if err := store.WriteJSON(file, told); err != nil {
		slog.Error("remembering what was announced", "error", err)
	}
}

// tellNew announces what is not in told yet, and adds it there.
func (m *Manager) tellNew(s State, d Debian, told map[string]string) (changed bool) {
	publish := func(kind, key, what, subject, text string) {
		if told[key] != what {
			told[key], changed = what, true
			events.Publish(kind, subject, text)
		}
	}
	say := func(key, what, subject, text string) { publish("update-available", key, what, subject, text) }
	var fixes, all []string
	for _, p := range d.besides(s.ready(m.system)) {
		if p.Security {
			all = append(all, p.Name+"="+p.To)
			// Many come in several packages. The list is on the page.
			fixes = append(fixes, p.Name)
		}
	}
	if key := "base-os"; len(all) > 0 {
		if n := len(fixes); n > 5 {
			fixes = append(fixes[:5], strconv.Itoa(n-5)+" more")
		}
		say(key, strings.Join(all, " "), "base OS", "Debian has security fixes for "+strings.Join(fixes, ", "))
	}
	m.mu.Lock()
	// Not the one that is being installed.
	fresh := func(x *found) bool {
		return x != nil && s.lacks(x.Manifest) && (s.Live == nil || s.Live.To != x.Version)
	}
	if x := m.online; fresh(x) {
		text := "Version " + x.Version + " of Kuvryn Guard is available"
		if x.secures {
			text += ", with security fixes"
		}
		say("firewall", x.Version, x.Version, text)
	}
	if x := m.held; fresh(x) {
		publish("update-held", "held", x.Version, x.Version, "Version "+x.Version+" of Kuvryn Guard has security fixes, but the channel "+string(m.channel)+" leaves it out")
	}
	for name := range m.modules {
		if x := m.newModule(name); x != nil {
			say("module/"+name, x.Version, name, "There is an update of the module "+name+": "+moduleVersion(x.Program, x.Version))
		}
	}
	for _, c := range m.containers {
		if c.Newer != nil {
			say("container/"+c.Name, *c.Newer, c.Name, "There is a newer image for the container "+c.Name+": "+*c.Newer)
		}
	}
	m.mu.Unlock()
	return changed
}
