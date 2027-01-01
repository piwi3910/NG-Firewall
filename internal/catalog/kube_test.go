package catalog

import (
	"slices"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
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
	if pool.Name != "wiki-80" || pool.Servers[0].Port != 3000 || len(model.List(e.ServerPools)) != 1 {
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
	if p := model.List(c.ServerPools); len(p) != 1 || p[0].Name != "wiki-81" || model.Containers(c)[1].Address != l[0].Address || !strings.HasSuffix(model.Containers(c)[1].Image, ":3") {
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
