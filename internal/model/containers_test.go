package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestFilesAndDirectoriesOfContainers(t *testing.T) {
	check := func(edit func(x *api.Container)) string {
		x := api.Container{Name: "web", Image: "nginx:1", Interface: "apps", Address: "192.168.50.10"}
		edit(&x)
		c := Config{Interfaces: []api.Interface{{Name: "apps", Type: api.InterfaceTypeBridge, Mode: "static", Addresses: &[]string{"192.168.50.1/24"}}}, Containers: &[]api.Container{x}}
		var out []string
		for _, p := range Validate(c) {
			if strings.Contains(strings.Join(p.Path, "."), "containers") {
				out = append(out, p.Message)
			}
		}
		return strings.Join(out, "\n")
	}
	file := func(at, text string) func(x *api.Container) {
		return func(x *api.Container) { x.Files = &[]api.ContainerFile{{Path: at, Text: text}} }
	}
	share := func(d api.ContainerShare) func(x *api.Container) {
		return func(x *api.Container) { x.SharedDirectories = &[]api.ContainerShare{d} }
	}
	host := func(l ...api.ContainerHost) func(x *api.Container) {
		return func(x *api.Container) { x.Hosts = &l }
	}
	for _, v := range []struct {
		name, want string
		edit       func(x *api.Container)
	}{
		{"fine", "", func(x *api.Container) {
			file("/etc/a.conf", "x\n\ty\n")(x)
			share(api.ContainerShare{Path: "/data", Name: "data", Directory: Ptr("a/b")})(x)
			host(api.ContainerHost{Name: "db", Address: "192.168.50.11"})(x)
			x.WorkingDirectory, x.Group, x.Command, x.Arguments = Ptr("/app"), Ptr(33), &[]string{"sh", "-c", "a\nb"}, &[]string{"a\tb\n"}
			x.Environment = &[]api.ContainerSetting{{Name: "KEY", Value: "two\nlines"}}
			x.Companions = &[]api.ContainerCompanion{{Name: "db", Image: "y:1", Command: x.Command, Environment: x.Environment, Files: &[]api.ContainerFile{{Path: "/b", Text: "a\nb\n"}}}}
		}},
		{"kernel", "not a full path", file("/proc/sys/kernel/x", "")},
		{"colon", "not a full path", file("/a:b", "")},
		{"dots", "not a full path", file("/a/../../b", "")},
		{"large", "up to 1 MB", file("/a", strings.Repeat("x", maxContainerFile+1))},
		{"out of it", "not a directory in it", share(api.ContainerShare{Path: "/a", Name: "a", Directory: Ptr("../b")})},
		{"name", "small letters", share(api.ContainerShare{Path: "/a", Name: "../b"})},
		{"twice", "listed twice", func(x *api.Container) {
			x.Volumes = &[]string{"/a"}
			share(api.ContainerShare{Path: "/a", Name: "a"})(x)
		}},
		{"no address", "not an IPv4 address", host(api.ContainerHost{Name: "db", Address: "nothing"})},
		{"same name", "used twice", host(api.ContainerHost{Name: "db", Address: "192.168.50.11"}, api.ContainerHost{Name: "db", Address: "192.168.50.12"})},
		{"no program", "has to be a program", func(x *api.Container) { x.Command = &[]string{""} }},
		{"directory", "not a full path", func(x *api.Container) { x.WorkingDirectory = Ptr("app") }},
		{"zero", "zero byte", func(x *api.Container) { x.Environment = &[]api.ContainerSetting{{Name: "A", Value: "a\x00"}} }},
		{"zero in a file", "zero byte", file("/a", "a\x00")},
		{"group", "between 0 and 65535", func(x *api.Container) { x.Group = Ptr(70000) }},
	} {
		if got := check(v.edit); v.want == "" && got != "" || !strings.Contains(got, v.want) {
			t.Errorf("%s: %q", v.name, got)
		}
	}
}
