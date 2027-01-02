package catalog

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const wikiFile = `
apiVersion: v1
kind: Secret
metadata: { name: wiki }
data: { password: c2VjcmV0 }
---
apiVersion: v1
kind: ConfigMap
metadata: { name: wiki }
data: { DB_TYPE: postgres, DB_HOST: db.default.svc.cluster.local }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: wiki }
spec:
  replicas: 2
  selector: { matchLabels: { app: wiki } }
  template:
    metadata: { labels: { app: wiki } }
    spec:
      containers:
        - name: wiki
          image: docker.io/requarks/wiki:2
          args: [--name, $(DB_TYPE)]
          envFrom: [{ configMapRef: { name: wiki } }]
          env:
            - { name: DB_PASS, valueFrom: { secretKeyRef: { name: wiki, key: password } } }
          ports: [{ name: http, containerPort: 3000 }]
          resources: { limits: { memory: 512Mi, cpu: 500m } }
        - name: helper
          image: docker.io/library/busybox:1
---
apiVersion: apps/v1
kind: StatefulSet
metadata: { name: postgres }
spec:
  selector: { matchLabels: { app: db } }
  serviceName: db
  template:
    metadata: { labels: { app: db } }
    spec:
      securityContext: { runAsUser: 999 }
      containers:
        - name: postgres
          image: docker.io/library/postgres:17
          volumeMounts: [{ name: data, mountPath: /var/lib/postgresql/data }]
  volumeClaimTemplates:
    - metadata: { name: data }
      spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 1Gi } } }
---
apiVersion: v1
kind: Service
metadata: { name: db }
spec: { selector: { app: db }, ports: [{ port: 5432 }] }
---
apiVersion: v1
kind: Service
metadata: { name: wiki }
spec: { type: LoadBalancer, selector: { app: wiki }, ports: [{ name: web, port: 80, targetPort: http }] }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: wiki }
spec:
  rules:
    - host: wiki.example.com
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: wiki, port: { name: web } } } }
          - { path: /api, pathType: Prefix, backend: { service: { name: wiki, port: { number: 80 } } } }
`

func TestKubernetesFile(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "ntfy", api.InstallRequest{}) // makes the network for apps
	before := model.Clone(c)
	r := api.KubernetesFile{Text: wikiFile, From: &[]string{"inside"}}
	out, err := Apply(&c, r, around())
	if err != nil {
		t.Fatal(err)
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	l := model.Containers(c)[1:]
	if len(l) != 2 || setting(l[0].Environment, "DB_PASS") != "secret" || (*l[0].Arguments)[1] != "postgres" || *l[0].MemoryMb != 512 || model.Companions(l[0])[0].Name != "helper" {
		t.Errorf("%+v", l)
	}
	if *l[1].User != 999 || !slices.Equal(*l[1].Volumes, []string{"/var/lib/postgresql/data"}) {
		t.Errorf("%+v", l[1])
	}
	e := model.Effective(c)
	hosts := map[string]string{}
	for _, h := range model.List(e.Dns.Hosts) {
		hosts[h.Name] = h.Address
	}
	db := model.Containers(e)[2].Address
	if hosts["db"] != db || hosts["db.default.svc.cluster.local"] != db || hosts["wiki.example.com"] == "" {
		t.Errorf("%v, database at %s", hosts, db)
	}
	pool := model.List(e.ServerPools)[0]
	if pool.Name != "wiki-80" || pool.Servers[0].Port != 3000 || len(model.List(e.ServerPools)) != 2 {
		t.Errorf("%+v", pool)
	}
	// The load balancer, and the longer path first.
	var paths []string
	for _, p := range c.Policies {
		if p.SendTo != nil {
			paths = append(paths, string(*p.SendTo.Mode)+model.Str(p.SendTo.Path))
		}
	}
	if !slices.Equal(paths, []string{"tcp", "http/api", "http"}) {
		t.Error(paths)
	}
	if len(out.Offered) != 3 || !strings.HasSuffix(out.Offered[0], ":80 (tcp)") || !strings.Contains(strings.Join(out.Notes, "\n"), "not 2 times") {
		t.Errorf("%+v", out)
	}

	// The same file again changes nothing, and what somebody added stays.
	c.Policies[len(c.Policies)-1].Log = model.Ptr(true)
	same := model.Clone(c)
	if _, err := Apply(&c, r, around()); err != nil || len(model.Diff(same, c)) > 0 {
		t.Errorf("%v %+v", err, model.Diff(same, c))
	}
	// Another version of it changes what it made.
	r.Text = strings.NewReplacer("wiki:2", "wiki:3", "port: 80, targetPort", "port: 81, targetPort", "number: 80", "number: 81").Replace(wikiFile)
	if _, err := Apply(&c, r, around()); err != nil {
		t.Fatal(err)
	}
	if p := model.List(c.ServerPools); len(p) != 2 || p[0].Name != "wiki-81" || p[1].Name != "wiki-81-web" || model.Containers(c)[1].Address != l[0].Address || !strings.HasSuffix(model.Containers(c)[1].Image, ":3") {
		t.Errorf("%+v %+v", p, model.Containers(c)[1])
	}
	r.Remove = model.Ptr(true)
	if _, err := Apply(&c, r, around()); err != nil || len(model.Diff(before, c)) > 0 {
		t.Errorf("%v, left: %+v", err, model.Diff(before, c))
	}
}

func TestKubernetesFileRefuses(t *testing.T) {
	pod := func(spec string) string {
		return "kind: Pod\nmetadata: { name: x, labels: { a: b } }\nspec: { " + spec + " }\n"
	}
	for text, want := range map[string]string{
		"":              "The file is empty",
		"a: [":          "no Kubernetes file",
		"kind: CronJob": "this kind is not possible",
		pod("hostNetwork: true, containers: [{ name: x, image: y }]"):                                                                                                                                   "hostNetwork is not possible",
		pod("containers: [{ name: x, image: y, command: [sh] }]"):                                                                                                                                       "command is not possible",
		pod("containers: [{ name: x, image: y, securityContext: { privileged: true } }]"):                                                                                                               "privileged is not possible",
		pod("containers: [{ name: x, image: y, securityContext: { capabilities: { add: [NET_ADMIN] } } }]"):                                                                                             "more capabilities",
		pod("volumes: [{ name: v, hostPath: { path: /etc } }], containers: [{ name: x, image: y, volumeMounts: [{ name: v, mountPath: /etc }] }]"):                                                      "the volume v is a hostPath",
		pod("volumes: [{ name: v, emptyDir: {} }], containers: [{ name: x, image: y, volumeMounts: [{ name: v, mountPath: /a }] }, { name: z, image: y, volumeMounts: [{ name: v, mountPath: /a }] }]"): "used in two places",
		pod("initContainers: [{ name: i, image: y }], containers: [{ name: x, image: y }]"):                                                                                                             "runs once before the others",
		pod("containers: [{ name: x, image: y, env: [{ name: A, valueFrom: { secretKeyRef: { name: s, key: k } } }] }]"):                                                                                "no Secret s k",
		pod("containers: [{ name: x, image: y }]") + "---\nkind: Service\nmetadata: { name: s }\nspec: { type: NodePort, selector: { a: b }, ports: [{ port: 80 }] }":                                   "type NodePort",
		pod("containers: [{ name: x, image: y }]") + "---\nkind: Service\nmetadata: { name: s }\nspec: { selector: { a: c }, ports: [{ port: 80 }] }":                                                   "has its labels",
		pod("containers: [{ name: x, image: y }]") + "---\nkind: Service\nmetadata: { name: s }\nspec: { type: LoadBalancer, loadBalancerIP: 10.9.9.9, selector: { a: b }, ports: [{ port: 80 }] }":     "in no network",
		pod("containers: [{ name: x, image: y }]") + "---\nkind: Service\nmetadata: { name: s }\nspec: { selector: { a: b }, ports: [{ port: 80 }] }\n---\nkind: Ingress\nmetadata: { name: i }\nspec: { tls: [{ hosts: [a.example.com] }], rules: [{ host: a.example.com, http: { paths: [{ backend: { service: { name: s, port: { number: 80 } } } }] } }] }": "Add a certificate for a.example.com",
		pod("securityContext: { runAsNonRoot: true }, containers: [{ name: x, image: y }]"):                                                                                                                                                                       "runAsNonRoot is only possible",
		pod("containers: [{ name: x, image: y, securityContext: { readOnlyRootFilesystem: true } }]"):                                                                                                                                                             "readOnlyRootFilesystem is not possible",
		pod("volumes: [{ name: v, emptyDir: {} }], containers: [{ name: x, image: y, volumeMounts: [{ name: v, mountPath: /a, readOnly: true }] }]"):                                                                                                              "the volume v is readOnly",
		"kind: Secret\nmetadata: { name: s }\nstringData: { k: hush }\n---\n" + pod("containers: [{ name: x, image: y, args: [\"--db=$(URL)\"], env: [{ name: P, valueFrom: { secretKeyRef: { name: s, key: k } } }, { name: URL, value: \"pg://$(P)@db\" }] }]"): "the argument --db=$(URL) contains something from a Secret",
		pod("containers: [{ name: x, image: y }]") + "---\nkind: Service\nmetadata: { name: s }\nspec: { selector: { c: \"\" }, ports: [{ port: 80 }] }":                                                                                                          "has its labels",
		strings.Replace(wikiFile, "path: /api, pathType: Prefix", "path: /api, pathType: Exact", 1):                                                                                                                                                               "the pathType Exact of /api",
	} {
		c := engine.FirstConfig([]string{"eth0", "eth1"})
		if _, err := Apply(&c, api.KubernetesFile{Text: text, From: &[]string{"inside"}}, around()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\ngot %v\nwant %s", text, err, want)
		}
	}
	// What others made stays theirs.
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "ntfy", api.InstallRequest{})
	if _, err := Apply(&c, api.KubernetesFile{Text: strings.ReplaceAll(pod("containers: [{ name: x, image: y }]"), "name: x, labels", "name: ntfy, labels")}, around()); err == nil || !strings.Contains(err.Error(), "already a container ntfy") {
		t.Error(err)
	}
}

// UDP is forwarded, and the address can be one in a network that is there.
func TestKubernetesAddress(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	out, err := Apply(&c, api.KubernetesFile{From: &[]string{"inside"}, Text: `
kind: Pod
metadata: { name: dns, labels: { a: b } }
spec: { containers: [{ name: dns, image: y }] }
---
kind: Service
metadata: { name: dns }
spec: { type: LoadBalancer, loadBalancerIP: 192.168.1.60, selector: { a: b }, ports: [{ port: 53, targetPort: 5353, protocol: UDP }] }
`}, around())
	if err != nil || len(out.Offered) != 1 || out.Offered[0] != "192.168.1.60:53 (udp)" {
		t.Fatalf("%+v %v", out, err)
	}
	if p := model.Validate(c); len(p) > 0 || !slices.Contains(*c.Interfaces[1].Addresses, "192.168.1.60/32") {
		t.Errorf("%v %v", p, *c.Interfaces[1].Addresses)
	}
}

func applied(t *testing.T, c *model.Config, text string, from ...string) Offered {
	t.Helper()
	out, err := Apply(c, api.KubernetesFile{Text: text, From: &from}, around())
	if err != nil {
		t.Fatal(err)
	}
	if p := model.Validate(*c); len(p) > 0 {
		t.Fatal(p)
	}
	return out
}

// All problems are in the answer, not only the first.
func TestKubernetesFileTellsAll(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	_, err := Apply(&c, api.KubernetesFile{Text: strings.Repeat("---\nkind: Job\nmetadata: { name: N }\n", 1) + func() (s string) {
		for _, n := range strings.Split("abcdefghijklmnopqrst", "") {
			s += "---\nkind: Job\nmetadata: { name: " + n + " }\n"
		}
		return
	}()}, around())
	if n := strings.Count(err.Error(), "not possible"); n != 21 {
		t.Errorf("%d: %v", n, err)
	}
}

// A later version of a file takes away what it no longer has, and keeps what
// somebody added at the right place.
func TestKubernetesFileChanges(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	applied(t, &c, wikiFile, "inside")
	protect := func(path string) *api.Policy {
		for i, p := range c.Policies {
			if p.SendTo != nil && *p.SendTo.Mode == "http" && model.Str(p.SendTo.Path) == path {
				return &c.Policies[i]
			}
		}
		t.Fatalf("no policy for %q", path)
		return nil
	}
	protect("/api").Log = model.Ptr(true)
	longer := strings.Replace(wikiFile, "          - { path: /api,", "          - { path: /api/v2/open, pathType: Prefix, backend: { service: { name: wiki, port: { number: 80 } } } }\n          - { path: /api,", 1)
	applied(t, &c, strings.ReplaceAll(longer, "wiki.example.com", "docs.example.com"), "inside")
	if model.Bool(protect("/api/v2/open").Log) {
		t.Error("the setting went to another path")
	}
	applied(t, &c, longer, "inside")
	protect("/api").Log = model.Ptr(true)
	longest := strings.Replace(longer, "          - { path: /api,", "          - { path: /api/v2/open/all, pathType: Prefix, backend: { service: { name: wiki, port: { number: 80 } } } }\n          - { path: /api,", 1)
	applied(t, &c, longest, "inside")
	if !model.Bool(protect("/api").Log) || model.Bool(protect("/api/v2/open").Log) || model.Bool(protect("/api/v2/open/all").Log) {
		t.Error("the setting went to another path")
	}
	var order []string
	for _, p := range c.Policies {
		if p.SendTo != nil && *p.SendTo.Mode == "http" {
			order = append(order, model.Str(p.SendTo.Path))
		}
	}
	if !slices.Equal(order, []string{"/api/v2/open/all", "/api/v2/open", "/api", ""}) {
		t.Error(order)
	}
	for _, h := range *c.Dns.Hosts {
		if h.Name == "docs.example.com" {
			t.Error("the old host name is still there")
		}
	}

	// Without the ingress and the service, what led there goes as well.
	less := wikiFile[:strings.LastIndex(wikiFile, "---\napiVersion: v1\nkind: Service")]
	out := applied(t, &c, less, "inside")
	if len(model.List(c.ServerPools)) != 0 || slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return ownerOf(p.Description) != "" }) || addressOwner(c, "wiki-web")+addressOwner(c, "wiki-lb") != "" {
		t.Errorf("%+v %+v", model.List(c.ServerPools), c.Policies)
	}
	if len(out.Offered) != 0 {
		t.Error(out.Offered)
	}
	out = applied(t, &c, "kind: Pod\nmetadata: { name: x }\nspec: { containers: [{ name: x, image: y }] }\n")
	if !strings.Contains(strings.Join(out.Notes, "\n"), "The container wiki came from") {
		t.Error(out.Notes)
	}
}

// What has the same name in another namespace, or belongs to somebody else, stays.
func TestKubernetesFileOwners(t *testing.T) {
	refused := func(c model.Config, text, want string) {
		t.Helper()
		if _, err := Apply(&c, api.KubernetesFile{Text: text, From: &[]string{"inside"}}, around()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %s", err, want)
		}
	}
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	applied(t, &c, wikiFile, "inside")
	refused(c, "kind: Pod\nmetadata: { name: wiki, namespace: other }\nspec: { containers: [{ name: wiki, image: y }] }\n", "already a container wiki")

	c = engine.FirstConfig([]string{"eth0", "eth1"})
	c.Addresses = append(c.Addresses, api.Address{Name: "wiki-lb", Type: api.AddressTypeStatic, Values: &[]string{"192.168.1.9"}})
	refused(c, wikiFile, "already an address object wiki-lb")
	refused(c, strings.Replace(wikiFile, "type: LoadBalancer", "type: LoadBalancer, loadBalancerIP: 192.168.1.60", 1), "already an address object wiki-lb")

	c = engine.FirstConfig([]string{"eth0", "eth1"})
	c.Dns.Hosts = &[]api.DnsHost{{Name: "wiki.example.com", Address: "192.168.1.9"}}
	refused(c, wikiFile, "wiki.example.com leads to 192.168.1.9 already")
}

func TestKubernetesNamesAndChecks(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	long := "a-service-with-a-very-long-name" // 31 characters
	text := strings.NewReplacer("metadata: { name: wiki }\nspec: { type", "metadata: { name: "+long+" }\nspec: { type", "service: { name: wiki", "service: { name: "+long,
		"kind: Ingress\nmetadata: { name: wiki }", "kind: Ingress\nmetadata: { name: "+long+", annotations: { nginx.ingress.kubernetes.io/backend-protocol: HTTPS } }",
		"ports: [{ name: http, containerPort: 3000 }]", "ports: [{ name: http, containerPort: 3000 }]\n          readinessProbe: { httpGet: { path: /healthz, port: http, scheme: HTTPS } }\n          livenessProbe: { tcpSocket: { port: http } }").Replace(wikiFile)
	before := model.Clone(c)
	out := applied(t, &c, text, "inside")
	l := model.List(c.ServerPools)
	if len(l) != 2 || l[0].ServerTls != nil || l[0].HealthPath != nil || l[1].ServerTls == nil || model.Str(l[1].HealthPath) != "/healthz" {
		t.Errorf("%+v", l)
	}
	if n := strings.Join(out.Notes, "\n"); !strings.Contains(n, "livenessProbe of wiki") || strings.Contains(n, "readinessProbe") {
		t.Error(n)
	}
	// A check that the file no longer has goes.
	applied(t, &c, strings.Replace(text, "readinessProbe: { httpGet: { path: /healthz, port: http, scheme: HTTPS } }", "stdin: false", 1), "inside")
	if l := model.List(c.ServerPools); l[1].HealthPath != nil {
		t.Errorf("%+v", l)
	}
	if _, err := Apply(&c, api.KubernetesFile{Text: text, Remove: model.Ptr(true)}, around()); err != nil {
		t.Fatal(err)
	}
	c.Interfaces, c.Zones, c.Containers = before.Interfaces, before.Zones, before.Containers
	if s := c.Dns.Hosts; s != nil || len(c.Services) != len(before.Services) || c.ServerPools != nil {
		t.Errorf("left: %+v", model.Diff(before, c))
	}
}

// Another network gives the containers other addresses, and the names follow.
func TestKubernetesFileMoves(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	applied(t, &c, wikiFile, "inside")
	other := model.Clone(c).Interfaces[len(c.Interfaces)-1]
	other.Name, other.Addresses = "apps2", &[]string{"10.77.0.1/24"}
	c.Interfaces = append(c.Interfaces, other)
	c.Zones = append(c.Zones, api.Zone{Name: "apps2", Interfaces: []string{"apps2"}})
	if _, err := Apply(&c, api.KubernetesFile{Text: wikiFile, From: &[]string{"inside"}, Interface: model.Ptr("apps2")}, around()); err != nil {
		t.Fatal(err)
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	e := model.Effective(c)
	db := addressOf(e, "postgres")
	if !strings.HasPrefix(db, "10.77.0.") || model.List(e.ServerPools)[0].Servers[0].Address != "wiki" || !strings.HasPrefix(addressOf(e, "wiki"), "10.77.0.") ||
		!slices.ContainsFunc(*e.Dns.Hosts, func(h api.DnsHost) bool { return h.Name == "db" && h.Address == db }) {
		t.Errorf("database at %s, names %+v, servers %+v", db, *e.Dns.Hosts, model.List(e.ServerPools))
	}
}
