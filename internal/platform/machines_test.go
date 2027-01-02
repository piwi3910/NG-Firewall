package platform

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/machines"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// cluster is a Kubernetes that only remembers, by path.
type cluster struct {
	objects map[string]map[string]any
	// slow machines take their time to shut down, and so does KubeVirt.
	slow bool
}

func (k *cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	answer := func(x any) { _ = json.NewEncoder(w).Encode(x) }
	switch r.Method {
	case http.MethodPatch:
		b, _ := io.ReadAll(r.Body)
		var o map[string]any
		if json.Unmarshal(b, &o) != nil {
			http.Error(w, "{}", http.StatusBadRequest)
			return
		}
		if o["kind"] == "KubeVirt" {
			o["status"] = map[string]any{"phase": "Deployed"}
		}
		if old := k.objects[path]; old != nil && old["metadata"].(map[string]any)["deletionTimestamp"] != nil {
			answer(old) // nothing stops a deletion
			return
		}
		k.objects[path] = o
		if o["kind"] == "VirtualMachine" {
			// What the controller of KubeVirt does.
			one := strings.Replace(path, "/virtualmachines/", "/virtualmachineinstances/", 1)
			if k.objects[one] == nil {
				m := o["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)
				k.objects[one] = map[string]any{"metadata": map[string]any{"name": o["metadata"].(map[string]any)["name"], "annotations": m["annotations"]}}
			}
		}
		answer(o)
	case http.MethodDelete:
		if k.objects[path] == nil {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		one := strings.Contains(path, "/virtualmachineinstances/")
		if one && k.slow {
			return
		}
		if k.slow && strings.Contains(path, "/kubevirts/") {
			k.objects[path]["metadata"].(map[string]any)["deletionTimestamp"] = "2027-01-01T21:00:00Z"
			return
		}
		delete(k.objects, path)
		if !one && !k.slow {
			delete(k.objects, strings.Replace(path, "/virtualmachines/", "/virtualmachineinstances/", 1))
		}
	case http.MethodGet:
		if o := k.objects[path]; o != nil {
			answer(o)
			return
		}
		if strings.Contains(path, "/kubevirts/") {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		items := []any{}
		for _, p := range slices.Sorted(maps.Keys(k.objects)) {
			if rest, ok := strings.CutPrefix(p, path+"/"); ok && !strings.Contains(rest, "/") {
				items = append(items, k.objects[p])
			}
		}
		answer(map[string]any{"items": items})
	}
}

// has lists the names of a kind.
func (k *cluster) has(kind string) string {
	var out []string
	for p := range k.objects {
		if rest, ok := strings.CutPrefix(p, resource(kind, UserNamespace)+"/"); ok {
			out = append(out, rest)
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func machinesOn(l ...api.VirtualMachine) model.Config {
	return model.Config{Interfaces: []api.Interface{{Name: "vms", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.50.1/24"}}}, VirtualMachines: &l}
}

func TestMachinesFollowTheConfiguration(t *testing.T) {
	k := &cluster{objects: map[string]map[string]any{}}
	s := httptest.NewServer(k)
	defer s.Close()
	m := New(true)
	m.client = &client{base: s.URL, http: s.Client()}
	x := api.VirtualMachine{Name: "one", Interface: "vms", Address: "192.168.50.10", Login: model.Ptr("me"), Password: model.Ptr("secret")}
	names := func(l []api.VirtualMachine) map[string]bool {
		out := map[string]bool{}
		for _, x := range l {
			out[x.Name] = true
		}
		return out
	}
	keep := func(l ...api.VirtualMachine) {
		t.Helper()
		m.virtual.disk = map[string]string{}
		if err := m.keepMachines(t.Context(), machinesOn(l...), l, names(l)); err != nil {
			t.Fatal(err)
		}
	}
	hash := func(name string) any {
		o := k.objects[resource("VirtualMachineInstance", UserNamespace)+"/"+name]
		if o == nil {
			return nil
		}
		return o["metadata"].(map[string]any)["annotations"].(map[string]any)[hashNote]
	}
	keep(x)
	first := hash("one")
	if k.has("VirtualMachine") != "one" || k.has("Secret") != "one-setup" || first == nil {
		t.Fatalf("machines %q, secrets %q", k.has("VirtualMachine"), k.has("Secret"))
	}
	keep(x)
	if hash("one") != first {
		t.Error("it restarts without a reason")
	}
	x.Description = model.Ptr("mine")
	keep(x)
	if hash("one") != first {
		t.Error("a description restarts it")
	}
	// A change takes a restart, which KubeVirt does once the old one is gone.
	x.MemoryMb = model.Ptr(4096)
	keep(x)
	if hash("one") != nil {
		t.Error("it goes on with the old settings")
	}
	m.virtual.applied = ""
	keep(x)
	if h := hash("one"); h == nil || h == first {
		t.Errorf("the new settings do not arrive: %v", h)
	}

	// Another name: the disks are the same, so both must never run together.
	k.slow = true
	x.Name = "two"
	keep(x)
	keep(x)
	if k.has("VirtualMachine") != "" || m.virtual.disk["two"] == "" {
		t.Errorf("machines %q, waits for %q", k.has("VirtualMachine"), m.virtual.disk["two"])
	}
	k.slow = false
	delete(k.objects, resource("VirtualMachineInstance", UserNamespace)+"/one")
	keep(x)
	if k.has("VirtualMachine") != "two" || k.has("Secret") != "two-setup" {
		t.Errorf("machines %q, secrets %q", k.has("VirtualMachine"), k.has("Secret"))
	}

	// Nothing stays that would use memory.
	for range 5 {
		if err := m.removeKubevirt(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for p := range k.objects {
		if strings.Contains(p, "/deployments/") || strings.Contains(p, "/kubevirts/") || strings.Contains(p, "/virtualmachine") {
			t.Errorf("%s is left", p)
		}
	}
	if m.virtual.installed {
		t.Error("it still counts as installed")
	}
}

// A restore of the only machine must not take KubeVirt away.
func TestKubevirtStaysDuringARestore(t *testing.T) {
	k := &cluster{objects: map[string]map[string]any{}}
	s := httptest.NewServer(k)
	defer s.Close()
	m := New(true)
	m.client = &client{base: s.URL, http: s.Client()}
	x := api.VirtualMachine{Name: "one", Interface: "vms", Address: "192.168.50.10", Login: model.Ptr("me"), Password: model.Ptr("secret")}
	c := machinesOn(x)
	m.config = c
	if err := m.keepMachines(t.Context(), c, []api.VirtualMachine{x}, map[string]bool{"one": true}); err != nil {
		t.Fatal(err)
	}
	there := func() bool { return k.objects[resource("KubeVirt", kubevirtNamespace)+"/kubevirt"] != nil }
	turn := func(n int) {
		t.Helper()
		for range n {
			if m.runMachines(t.Context(), m.without(c), nil); m.virtual.err != nil {
				t.Fatal(m.virtual.err)
			}
		}
	}
	m.hold("one", true)
	turn(5)
	if k.has("VirtualMachine") != "" || k.has("VirtualMachineInstance") != "" {
		t.Error("the machine runs while its disk is exchanged")
	}
	if !there() || !m.virtual.ready {
		t.Error("KubeVirt goes away during a restore")
	}

	// One that is off does not need it, also not during a restore.
	off := x
	off.Disabled = model.Ptr(true)
	m.config = machinesOn(off)
	turn(5)
	if there() {
		t.Error("KubeVirt stays for a machine that is off")
	}
	m.hold("one", false)
}

// Somebody switches the only machine off and on again, while KubeVirt is still going.
func TestKubevirtComesBackAfterItsEnd(t *testing.T) {
	k := &cluster{objects: map[string]map[string]any{}}
	s := httptest.NewServer(k)
	defer s.Close()
	m := New(true)
	m.client = &client{base: s.URL, http: s.Client()}
	x := api.VirtualMachine{Name: "one", Interface: "vms", Address: "192.168.50.10", Login: model.Ptr("me"), Password: model.Ptr("secret")}
	keep := func() {
		t.Helper()
		if err := m.keepMachines(t.Context(), machinesOn(x), []api.VirtualMachine{x}, map[string]bool{"one": true}); err != nil {
			t.Fatal(err)
		}
	}
	keep()
	for range 3 {
		if err := m.removeKubevirt(t.Context()); err != nil {
			t.Fatal(err)
		}
		k.slow = k.has("VirtualMachineInstance") == ""
	}
	at := resource("KubeVirt", kubevirtNamespace) + "/kubevirt"
	if k.objects[at] == nil {
		t.Fatal("it is gone at once, which tests nothing")
	}
	keep()
	if m.virtual.ready || !m.virtual.setUp.IsZero() || k.has("VirtualMachine") != "" {
		t.Error("it counts on a KubeVirt that is going")
	}
	delete(k.objects, at)
	keep()
	if k.objects[at] == nil || k.has("VirtualMachine") != "one" {
		t.Error("KubeVirt does not come back")
	}
	// It is also made again when somebody deletes it by hand.
	delete(k.objects, at)
	keep()
	if k.objects[at] == nil {
		t.Error("KubeVirt stays away")
	}
}

func TestMachineObject(t *testing.T) {
	x := api.VirtualMachine{Name: "win", Interface: "vms", Address: "192.168.50.10", Installer: model.Ptr("https://example.com/win.iso"), Tpm: model.Ptr(true),
		Firmware: model.Ptr(api.VirtualMachineFirmwareSecureBoot), Devices: model.Ptr(api.VirtualMachineDevicesCommon), Disks: &[]api.VirtualDisk{{Name: "data", SizeGb: 5}}}
	l := machine(machinesOn(x), x, "/v", []string{"192.168.50.1"}, nil, nil, "")
	b, _ := json.Marshal(l)
	s := string(b)
	// Without an image or a user there is nothing to tell at the first start.
	if len(l) != 1 || strings.Contains(s, "cloudInit") {
		t.Errorf("%d objects: %s", len(l), s)
	}
	for _, want := range []string{`"path":"` + machines.Dir("/v", "win", "data"), `"cdrom":{"bus":"sata"}`, `"model":"e1000e"`, `"secureBoot":true`, `"smm":{}`, `"tpm":{}`, `"nameservers":["192.168.50.1"]`, `"guest":"2048Mi"`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s in %s", want, s)
		}
	}
}

func TestFirstStart(t *testing.T) {
	x := api.VirtualMachine{Name: "debian", Login: model.Ptr("me"), Password: model.Ptr("a: \"b\"\\ #'")}
	own := firstStart(x)
	var c struct {
		Chpasswd struct {
			Users []struct{ Password string }
		}
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(own, "#cloud-config\n")), &c); err != nil || len(c.Chpasswd.Users) != 1 || c.Chpasswd.Users[0].Password != *x.Password {
		t.Errorf("%v in %s", err, own)
	}
	script := "#!/bin/sh\n" + strings.Repeat("echo something long\n", 20)
	x.Setup = &script
	both := firstStart(x)
	if both != firstStart(x) {
		t.Error("it changes each time, which restarts the machine")
	}
	_, rest, _ := strings.Cut(both, "text/x-shellscript")
	_, rest, _ = strings.Cut(strings.ReplaceAll(rest, "\r", ""), "\n\n")
	body, _, _ := strings.Cut(rest, "\n--")
	if got, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body, "\n", "")); err != nil || string(got) != script {
		t.Errorf("the script arrives as %q, %v", got, err)
	}
}

// What the makers publish must still have all the places that are changed in it.
func TestKubevirtListensOnlyHere(t *testing.T) {
	l, err := kubevirt(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range l {
		kind, ns, _ := place(o)
		resource(kind, ns) // or it panics
		if kind != "Deployment" {
			continue
		}
		b, _ := json.Marshal(o)
		for _, want := range []string{`"hostNetwork":true`, `"--listen","198.18.0.1"`, `KV_IO_EXTRA_ENV_KUBERNETES_SERVICE_HOST`, `"replicas":1`} {
			if !strings.Contains(string(b), want) {
				t.Errorf("the operator lacks %s", want)
			}
		}
	}
}

func TestStateOfMachine(t *testing.T) {
	for status, want := range map[string]api.ModuleState{
		`{"printableStatus":"Running"}`: api.ModuleStateRunning, `{"printableStatus":"Starting"}`: api.ModuleStateStarting, `{"printableStatus":"Paused"}`: api.ModuleStateFault,
		`{"printableStatus":"Starting","conditions":[{"type":"Failure","status":"True","message":"no room"}]}`:                                            api.ModuleStateFault,
		`{"printableStatus":"ErrorUnschedulable","conditions":[{"type":"PodScheduled","status":"False","message":"Insufficient cpu"}]}`:                   api.ModuleStateStarting,
		`{"printableStatus":"CrashLoopBackOff","conditions":[{"type":"PodScheduled","status":"False","message":"Insufficient devices.kubevirt.io/kvm"}]}`: api.ModuleStateStarting,
		`{"printableStatus":"CrashLoopBackOff"}`: api.ModuleStateFault,
		`{"printableStatus":"SomethingNew"}`:     api.ModuleStateFault,
	} {
		var x vm
		if err := json.Unmarshal([]byte(`{"status":`+status+`}`), &x); err != nil {
			t.Fatal(err)
		}
		if got, why := stateOf(x); got != want || got == api.ModuleStateFault && model.Str(why) == "" {
			t.Errorf("%s is %s, %s", status, got, model.Str(why))
		}
	}
}

func TestNoMachinesNoModule(t *testing.T) {
	m := New(true)
	modules := map[string]api.ModuleStatus{}
	m.judgeMachines(machinesOn(api.VirtualMachine{Name: "a", Disabled: model.Ptr(true)}), modules, nil, func(string, bool) bool { return false })
	if len(modules) != 0 {
		t.Error("KubeVirt counts as on")
	}
}
