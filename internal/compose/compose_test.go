package compose

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestRefuses(t *testing.T) {
	one := func(s string) string { return "services: { a: { image: x, " + s + " } }" }
	for text, want := range map[string]string{
		"a: [":                          "no file for Docker Compose",
		"services: {}":                  "no services",
		"services: { a: { build: . } }": "cannot build",
		one("privileged: true"):         "privileged is not possible",
		one("network_mode: host"):       "gets around the policies",
		one("network_mode: service:b"):  "uses the network of b",
		one("cap_add: [NET_ADMIN]"):     "NET_ADMIN",
		one("devices: [/dev/ttyUSB0]"):  "devices is not possible",
		one("pid: host"):                "pid: host",
		one("user: app"):                "needs a number",
		one("ports: ['1-100:1-100']"):   "too many ports",
		one("ports: ['80:x']"):          "is not a port",
		one("new_thing: 1"):             "new_thing is not possible",
		one("env_file: b.env"):          "add the file b.env",
		one("mem_limit: lots"):          "no amount of memory",
		one("command: \"'a\""):          "has no end",
		one("volumes: ['/etc:/x']"):     "belongs to the firewall",
		one("volumes: ['/:/x']"):        "belongs to the firewall",
		one("volumes: ['/var/run/docker.sock:/var/run/docker.sock']"): "no Docker",
		one("volumes: ['/var/lib/../../etc:/x']"):                     "belongs to the firewall",
		one("volumes: ['./a.conf:/etc/a.conf']"):                      "add the file ./a.conf",
		one("volumes: ['./conf:/etc/conf:ro']"):                       "add the files in ./conf",
		one("secrets: [s]"):                                           "no s under secrets",
		one("command: \"${X:?say it}\""):                              "Give the variable X a value: say it",
		one("command: \"${X\""):                                       "is not a variable",
		one("extends: { service: b }"):                                "extends is not possible",
	} {
		if p := Read(text, "", nil).Problems; !strings.Contains(strings.Join(p, "\n"), want) {
			t.Errorf("%s\ngot %q\nwant %s", text, p, want)
		}
	}
}

func TestReads(t *testing.T) {
	p := Read(`
x-common: &common { restart: always, environment: { A: 1, B: "x$$y" } }
services:
  a:
    <<: *common
    image: x
    ports: [80, "81:80/udp", "9000-9001:90-91", { target: 443, published: "8443" }]
    volumes: [/var/lib/a, "named:/n", "./data:/d", "/srv/b:/b", "/etc/localtime:/etc/localtime:ro", { type: volume, source: named, target: /m, volume: { subpath: s } }]
    tmpfs: /tmp
    secrets: [token]
    configs: [{ source: c, target: /etc/c }]
    extra_hosts: ["box:192.0.2.1"]
  b: { image: x, links: ["a:front"], profiles: [extra] }
  c: { image: x, links: ["a:front"] }
secrets: { token: { file: ./token } }
configs: { c: { content: "v=${V}" } }
`, "V=7", map[string]string{"token": "hush"})
	if len(p.Problems) > 0 || len(p.Services) != 2 {
		t.Fatalf("%+v", p)
	}
	a := p.Services[0]
	if want := []Port{{"tcp", 80, 80}, {"udp", 81, 80}, {"tcp", 9000, 90}, {"tcp", 9001, 91}, {"tcp", 8443, 443}}; !slices.Equal(a.Ports, want) {
		t.Errorf("%+v", a.Ports)
	}
	if want := []Variable{{"A", "1"}, {"B", "x$y"}}; !slices.Equal(a.Environment, want) {
		t.Errorf("%+v", a.Environment)
	}
	if want := []Mount{{Source: "a/var/lib/a", Target: "/var/lib/a"}, {Source: "volume named", Target: "/n"}, {Source: "directory data", Target: "/d"}, {Source: "directory /srv/b", Target: "/b"}, {Source: "volume named", Target: "/m", Directory: "s"}}; !reflect.DeepEqual(a.Mounts, want) {
		t.Errorf("%+v", a.Mounts)
	}
	if want := []File{{"/etc/c", "v=7"}, {"/run/secrets/token", "hush"}}; !slices.Equal(a.Files, want) {
		t.Errorf("%+v", a.Files)
	}
	if !slices.Equal(a.Names, []string{"front"}) || a.Hosts[0] != (Host{"box", "192.0.2.1"}) {
		t.Errorf("%+v", a)
	}
}

func TestFilesWithoutDirectory(t *testing.T) {
	p := Read("services: { a: { image: x, volumes: ['./conf/n.conf:/n.conf'] } }", "", map[string]string{"n.conf": "hi"})
	if len(p.Problems) > 0 || !slices.Equal(p.Services[0].Files, []File{{"/n.conf", "hi"}}) {
		t.Errorf("%+v", p)
	}
}

// A program can write to this directory, and finds the files that came with it there.
func TestDirectoryWithFiles(t *testing.T) {
	for _, n := range []string{"conf/prom/a/n.conf", "prom/a/n.conf"} {
		p := Read("services: { a: { image: x, volumes: ['./conf/prom:/etc/prom'] } }", "", map[string]string{n: "hi"})
		if len(p.Problems)+len(p.Notes) > 0 || !slices.Equal(p.Services[0].Files, []File{{"/etc/prom/a/n.conf", "hi"}}) || len(p.Services[0].Mounts) != 1 {
			t.Errorf("%s: %+v", n, p)
		}
	}
}

func TestVariables(t *testing.T) {
	r := &reader{values: map[string]string{"A": "a", "E": ""}}
	value := func(k string) (string, bool) { s, ok := r.values[k]; return s, ok }
	for s, want := range map[string]string{"$A-${A}": "a-a", "${E:-x}${E-x}": "x", "${N-${A:-b}}": "a", "${A:+y}${E:+y}": "y", "$$A $ 5$": "$A $ 5$", "${N}": ""} {
		if got := r.expand(s, value); got != want {
			t.Errorf("%s: %q", s, got)
		}
	}
	if len(r.Problems) > 0 {
		t.Error(r.Problems)
	}
	l := r.variables("# c\nexport X=1 # one\nY='a # $A'\nZ=\"two\nlines\\n${X}\"\n\nW=a#b\n", ".env")
	if want := []Variable{{"X", "1"}, {"Y", "a # $A"}, {"Z", "two\nlines\n1"}, {"W", "a#b"}}; !slices.Equal(l, want) {
		t.Errorf("%q", l)
	}
}

func TestWanted(t *testing.T) {
	got, maybe := Wanted("services: { a: { image: x, env_file: [a.env], volumes: ['./n.conf:/n.conf', './web:/web:ro', './data:/data'] } }", "")
	if want := []string{"a.env", "./n.conf", "./web"}; !slices.Equal(got, want) || !slices.Equal(maybe, []string{"./data"}) {
		t.Errorf("%q %q", got, maybe)
	}
}
