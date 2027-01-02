package catalog

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const shopFile = `
name: shop
services:
  web:
    image: nginx:1.29
    ports: ["8080:80", "127.0.0.1:9000:9000"]
    volumes: ["./nginx.conf:/etc/nginx/nginx.conf:ro", "pages:/pages:ro"]
    depends_on: [app]
  app:
    image: example/shop:${VERSION:-2}
    command: serve --db "the db"
    environment: { DB_HOST: db, DB_PASS: "${DB_PASS:?choose one}" }
    user: "1000:1001"
    volumes: ["pages:/srv/pages"]
    depends_on: { migrate: { condition: service_completed_successfully } }
  migrate:
    image: example/shop:${VERSION:-2}
    entrypoint: ["/bin/migrate"]
  db:
    image: postgres:17
    container_name: shop_db
    environment: [POSTGRES_PASSWORD]
    env_file: db.env
    volumes: ["data:/var/lib/postgresql/data"]
    networks: { inner: { aliases: [database] } }
    deploy: { resources: { limits: { memory: 1.5G } } }
networks: { inner: {} }
volumes: { data: {}, pages: {} }
`

func shopRequest() api.KubernetesFile {
	return api.KubernetesFile{Text: model.Ptr(shopFile), From: &[]string{"inside"}, FirewallAddress: model.Ptr(true), Values: model.Ptr("DB_PASS='a b'\nPOSTGRES_PASSWORD=\"x$DB_PASS\" # both\n"),
		Files: &[]api.NamedFile{{Name: "./nginx.conf", Text: "events {}"}, {Name: "db.env", Text: "LANG=C"}}}
}

func containerOf(t *testing.T, c model.Config, name string) api.Container {
	t.Helper()
	for _, x := range model.Containers(c) {
		if x.Name == name {
			return x
		}
	}
	t.Fatalf("no container %s", name)
	return api.Container{}
}

func TestComposeFile(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	before := model.Clone(c)
	out, err := Apply(&c, shopRequest(), nil, around())
	if err != nil {
		t.Fatal(err)
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	if out.Name != "shop" || !slices.Equal(out.Containers, []string{"shop-web", "shop-db"}) || !slices.Equal(out.Offered, []string{"192.168.1.1:8080 (tcp)"}) {
		t.Errorf("%+v", out)
	}
	// What uses the same data is one pod, and what prepares something comes first.
	web := containerOf(t, c, "shop-web")
	with := model.Companions(web)
	if len(with) != 2 || with[0].Name != "migrate" || !model.Bool(with[0].Once) || with[1].Name != "app" || model.Bool(with[1].Once) {
		t.Fatalf("%+v", with)
	}
	if app := with[1]; app.Image != "example/shop:2" || !slices.Equal(*app.Arguments, []string{"serve", "--db", "the db"}) || setting(app.Environment, "DB_PASS") != "a b" || *app.User != 1000 || *app.Group != 1001 || (*app.SharedDirectories)[0].Name != "pages" {
		t.Errorf("%+v", app)
	}
	if !slices.Equal(*with[0].Command, []string{"/bin/migrate"}) || (*web.Files)[0].Text != "events {}" || !model.Bool((*web.SharedDirectories)[0].ReadOnly) {
		t.Errorf("%+v %+v", with[0], web)
	}
	db := containerOf(t, c, "shop-db")
	if setting(db.Environment, "POSTGRES_PASSWORD") != "xa b" || setting(db.Environment, "LANG") != "C" || *db.MemoryMb != 1536 {
		t.Errorf("%+v", db)
	}
	// They find each other by the names of the file, which nobody else knows.
	e := model.Effective(c)
	for _, n := range []string{"db", "database", "shop-db"} {
		if !slices.ContainsFunc(*containerOf(t, e, "shop-web").Hosts, func(h api.ContainerHost) bool {
			return h.Name == n && h.Address == containerOf(t, e, "shop-db").Address
		}) {
			t.Errorf("no name %s in %+v", n, containerOf(t, e, "shop-web").Hosts)
		}
	}
	if c.Dns.Hosts != nil {
		t.Errorf("%+v", c.Dns.Hosts)
	}
	i := slices.IndexFunc(c.Policies, func(p api.Policy) bool { return p.SendTo != nil })
	if p := c.Policies[i]; *p.SendTo.Address != "shop-web" || *p.SendTo.Port != "80" || len(model.List(p.Destinations)) != 0 {
		t.Errorf("%+v", p)
	}

	same := model.Clone(c)
	if _, err := Apply(&c, shopRequest(), nil, around()); err != nil || len(model.Diff(same, c)) > 0 {
		t.Errorf("%v %+v", err, model.Diff(same, c))
	}
	// A second project with the same services is no trouble, and takes another port.
	r := shopRequest()
	r.Name = model.Ptr("other")
	if _, err := Apply(&c, r, nil, around()); err == nil || !strings.Contains(err.Error(), "port 8080 is already used") {
		t.Error(err)
	}
	c = model.Clone(same)
	r.FirewallAddress = nil
	if out, err := Apply(&c, r, nil, around()); err != nil || len(model.Validate(c)) > 0 || !strings.HasSuffix(out.Offered[0], ":8080 (tcp)") || strings.HasPrefix(out.Offered[0], "192.168.1.1:") {
		t.Errorf("%+v %v %v", out, err, model.Validate(c))
	}
	if err := Remove(&c, "other"); err != nil || len(model.Diff(same, c)) > 0 {
		t.Errorf("%v %+v", err, model.Diff(same, c))
	}
	// A service that the file no longer has goes.
	r = shopRequest()
	r.Text = model.Ptr(shopFile[:strings.Index(shopFile, "  db:\n")])
	r.Text = model.Ptr(strings.ReplaceAll(*r.Text, `, "pages:/pages:ro"`, "") + "volumes: {}\n")
	if out, err := Apply(&c, r, nil, around()); err != nil || len(out.Containers) != 2 || len(model.Validate(c)) > 0 {
		t.Errorf("%+v %v %v", out, err, model.Validate(c))
	}
	if s := strings.Join(strings.Fields(names(c)), " "); s != "shop-web shop-app" && s != "shop-app shop-web" {
		t.Error(s)
	}
	if err := Remove(&c, "shop"); err != nil || len(model.Diff(before, c)) > 0 {
		t.Errorf("%v %+v", err, model.Diff(before, c))
	}
	if err := Remove(&c, "shop"); !errors.Is(err, ErrNotInstalled) {
		t.Error(err)
	}
}

func names(c model.Config) (s string) {
	for _, x := range model.Containers(c) {
		s += x.Name + " "
	}
	return s
}

const chartFile = `
kind: ServiceAccount
metadata: { name: rel-graph }
---
kind: ConfigMap
metadata: { name: rel-graph, namespace: rel }
data: { graph.ini: "[server]", "run.sh": "#!/bin/sh" }
---
kind: Deployment
metadata: { name: rel-graph-with-a-name-that-is-rather-long, namespace: rel }
spec:
  template:
    metadata: { labels: { app: graph } }
    spec:
      hostNetwork: false
      securityContext: { runAsUser: 472, runAsGroup: 472, runAsNonRoot: true }
      initContainers:
        - { name: prepare, image: busybox:1, command: [sh, /config/run.sh], volumeMounts: [{ name: storage, mountPath: /data }, { name: config, mountPath: /config }] }
      containers:
        - name: graph
          image: graph:1
          securityContext: { readOnlyRootFilesystem: true, privileged: false, capabilities: { drop: [ALL] } }
          env: [{ name: POD_IP, valueFrom: { fieldRef: { fieldPath: status.podIP } } }]
          volumeMounts: [{ name: storage, mountPath: /data, subPath: graph }, { name: config, mountPath: /etc/graph.ini, subPath: graph.ini }]
      volumes: [{ name: storage, emptyDir: {} }, { name: config, configMap: { name: rel-graph } }]
---
kind: Service
metadata: { name: rel-graph }
spec: { type: %s, selector: { app: graph }, ports: [{ port: 80, targetPort: 3000 }] }
---
kind: Pod
metadata: { name: rel-test, annotations: { helm.sh/hook: test } }
spec: { containers: [{ name: t, image: t }] }
`

func TestChart(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	before := model.Clone(c)
	chart := &Chart{Name: "graph", Version: "1.2.3"}
	r := api.KubernetesFile{Name: model.Ptr("rel"), Text: model.Ptr(strings.Replace(chartFile, "%s", "ClusterIP", 1)), From: &[]string{"inside"}}
	out, err := Apply(&c, r, chart, around())
	if err != nil || len(model.Validate(c)) > 0 {
		t.Fatal(err, model.Validate(c))
	}
	if !strings.Contains(strings.Join(out.Notes, "\n"), "service.type: LoadBalancer") || len(out.Containers) != 1 {
		t.Errorf("%+v", out)
	}
	x := model.Containers(model.Effective(c))[0]
	first := model.Companions(x)[0]
	if !strings.HasSuffix(*x.Description, ", graph 1.2.3") || setting(x.Environment, "POD_IP") != x.Address || !model.Bool(x.ReadOnly) || *x.Group != 472 || len(*x.Files) != 1 || (*x.Files)[0].Path != "/etc/graph.ini" {
		t.Errorf("%+v", x)
	}
	if !model.Bool(first.Once) || len(*first.Files) != 2 || (*first.SharedDirectories)[0].Name != "storage" || *(*x.SharedDirectories)[0].Directory != "graph" {
		t.Errorf("%+v", first)
	}
	r.Text = model.Ptr(strings.Replace(chartFile, "%s", "LoadBalancer", 1))
	if out, err = Apply(&c, r, &Chart{Name: "graph", Version: "1.3.0"}, around()); err != nil || len(out.Offered) != 1 || len(model.Validate(c)) > 0 {
		t.Errorf("%+v %v", out, err)
	}
	if err := Remove(&c, "rel"); err != nil || len(model.Diff(before, c)) > 0 {
		t.Errorf("%v %+v", err, model.Diff(before, c))
	}
}

// Charts make up passwords each time. The data of their programs knows the first ones.
func TestChartKeepsPasswords(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	text := func(pass, mode string) string {
		return "kind: Secret\nmetadata: { name: s }\nstringData: { pass: " + pass + ", conf: 'p " + pass + "' }\n---\n" +
			"kind: Pod\nmetadata: { name: db }\nspec: { volumes: [{ name: s, secret: { secretName: s } }], containers: [" +
			"{ name: db, image: x, env: [{ name: MODE, value: " + mode + " }, { name: PASS, valueFrom: { secretKeyRef: { name: s, key: pass } } }], volumeMounts: [{ name: s, mountPath: /s }] }," +
			"{ name: more, image: y, env: [{ name: PASS, valueFrom: { secretKeyRef: { name: s, key: pass } } }] }] }"
	}
	use := func(first, second, mode string) {
		t.Helper()
		r := api.KubernetesFile{Text: model.Ptr(text(first, mode)), Name: model.Ptr("db")}
		if _, err := Apply(&c, r, &Chart{Name: "db", Version: "1", Again: text(second, mode)}, around()); err != nil {
			t.Fatal(err)
		}
	}
	is := func(pass, mode string) {
		t.Helper()
		x := containerOf(t, c, "db")
		i := slices.IndexFunc(*x.Files, func(f api.ContainerFile) bool { return f.Path == "/s/conf" })
		if setting(x.Environment, "PASS") != pass || setting(x.Environment, "MODE") != mode || (*x.Files)[i].Text != "p "+pass || setting((*x.Companions)[0].Environment, "PASS") != pass {
			t.Errorf("%+v", x)
		}
	}
	use("one", "two", "a")
	is("one", "a")
	use("three", "four", "b")
	is("one", "b")
	use("chosen", "chosen", "b") // the values name it now
	is("chosen", "b")
}
