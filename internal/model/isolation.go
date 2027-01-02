package model

import (
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// An app is a container, a pod or a virtual machine: what the user runs here and nobody
// has to trust. Each is kept apart from the firewall and from the other apps.

// KeepsApart reports whether the apps on i are kept apart from each other. A bridge
// without members has only apps on it, so traffic between them can pass the policies. On
// any other port an app is a device like those next to it, as somebody chose.
func KeepsApart(i api.Interface) bool {
	return i.Type == api.InterfaceTypeBridge && len(List(i.Members)) == 0
}

// Together names what x is a part of: a project that was imported as a whole, or an app
// of the catalogue in several containers. It is empty for a container on its own.
func Together(x api.Container) string {
	if s := Str(x.Description); strings.HasPrefix(s, "From a ") {
		if from, rest, ok := strings.Cut(s, ", pod "); ok {
			if project, _, ok := strings.Cut(rest, "/"); ok {
				return from + " " + project
			}
		}
	}
	if app, part, _ := strings.Cut(Str(x.App), "/"); app != "" {
		name := x.Name
		if part != "" {
			name = strings.TrimSuffix(name, "-"+part)
		}
		return app + " " + name
	}
	return ""
}

// Related lists pairs of addresses in the same network for apps that need no policy to
// reach each other, because they are parts of one thing. c is an effective configuration.
func Related(c Config) [][2]string {
	groups := map[string][]api.Container{}
	for _, x := range Containers(c) {
		if i, ok := FindInterface(c, x.Interface); ok && KeepsApart(i) && !Bool(x.Disabled) && Together(x) != "" {
			key := x.Interface + " " + Together(x)
			groups[key] = append(groups[key], x)
		}
	}
	var out [][2]string
	for _, l := range groups {
		for _, x := range l {
			for _, y := range l {
				if x.Name != y.Name {
					out = append(out, [2]string{x.Address, y.Address})
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b [2]string) int { return strings.Compare(a[0]+" "+a[1], b[0]+" "+b[1]) })
	return out
}
