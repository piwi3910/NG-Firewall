package platform

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/machines"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// KubeVirt runs virtual machines on Kubernetes. Its images are large, so they are not
// in a package: Kubernetes downloads them when the first machine is added, each by its
// digest. They go again when the last machine does.
const (
	kubevirtVersion   = "v1.10.0"
	kubevirtNamespace = "kubevirt"
	kubevirtRegistry  = "quay.io/kubevirt/"
	kubevirtOperator  = "virt-operator"
	subresources      = "/apis/subresources.kubevirt.io/v1/namespaces/" + UserNamespace + "/virtualmachineinstances/"
	// setupSuffix is in the name of the secret that has the first start of a machine.
	setupSuffix = "-setup"
	// shutdownTime is how long a system has to shut down before its power is cut.
	shutdownTime = 120
)

// kubevirtImages are the digests of kubevirtVersion, for all processors.
var kubevirtImages = map[string]string{
	"virt-operator":   "sha256:37c1287ad094eed25c4c6cc78744c06dd9bf340f7301eb0d26bdf3c4c230b738",
	"virt-api":        "sha256:876171a8625f7f20c337aba14d4ee4275923d612674c776fa25db5bf75901d5b",
	"virt-controller": "sha256:a3e588b9b88662153c29bc0c32f429b871880ff2a1aef6c01d83e69fc3d584ab",
	"virt-handler":    "sha256:1cc169b352ea09ad25824f633b955b2692a5a284c15e9689bf393992b1c6d199",
	"virt-launcher":   "sha256:e8ac130526a7ca76c93127cbe005e0c9d155361dfe3a16eaf8d3bb6fc8d659d1",
}

// kubevirtManifest is kubevirt-operator.yaml of that version, as its makers publish it.
//
//go:embed kubevirt/operator.yaml.gz
var kubevirtManifest []byte

// kubevirtPorts are where the parts of KubeVirt listen, at the address that only the
// firewall itself has. They share its network, because pods have no other here.
var kubevirtPorts = map[string]int{"virt-operator": 18443, "virt-api": 18445, "virt-controller": 18446, "virt-handler": 18447}

const (
	webhookPort = 8444 // of the operator, which cannot be changed
	screenPort  = 18448
	statsPort   = 18449
)

// kubevirtImage has no version next to the digest, because the operator would take both
// for its version.
func kubevirtImage(name string) string { return kubevirtRegistry + name + "@" + kubevirtImages[name] }

// kubevirt are the objects that install KubeVirt. emulate lets machines run without
// help from the processor, for tests. devices are those of the firewall that they may have.
func kubevirt(emulate bool, devices []object) ([]object, error) {
	out, err := documents(kubevirtManifest)
	if err != nil {
		return nil, err
	}
	for _, o := range out {
		if kind, _, name := place(o); kind == "Deployment" && name == kubevirtOperator {
			operatorHere(o)
		}
	}
	return append(out, kubevirtSettings(emulate, devices)), nil
}

// operatorHere makes the operator run on this one node, in the network of the firewall.
func operatorHere(o object) {
	spec := o["spec"].(object)
	spec["replicas"] = 1
	spec["strategy"] = object{"type": "Recreate"}
	pod := spec["template"].(object)["spec"].(object)
	pod["hostNetwork"], pod["tolerations"] = true, always
	delete(pod, "affinity")
	c := pod["containers"].([]any)[0].(object)
	c["image"] = kubevirtImage(kubevirtOperator)
	port := kubevirtPorts[kubevirtOperator]
	c["args"] = []string{"--listen", render.PlatformAddress, "--port", fmt.Sprint(port), "-v", "1"}
	c["ports"] = []object{{"name": "metrics", "containerPort": port, "protocol": "TCP"}, {"name": "webhooks", "containerPort": webhookPort, "protocol": "TCP"}}
	// The address of the service needs the proxy that does not run here. What has this
	// prefix, the operator passes on to all others.
	env := []object{}
	for n, v := range map[string]string{"KUBERNETES_SERVICE_HOST": render.PlatformAddress, "KUBERNETES_SERVICE_PORT": "6443"} {
		env = append(env, object{"name": n, "value": v}, object{"name": "KV_IO_EXTRA_ENV_" + n, "value": v})
	}
	slices.SortFunc(env, func(a, b object) int { return strings.Compare(a["name"].(string), b["name"].(string)) })
	for _, e := range c["env"].([]any) {
		e := e.(object)
		if e["name"] == "VIRT_OPERATOR_IMAGE" {
			e["value"] = kubevirtImage(kubevirtOperator)
		}
		env = append(env, e)
	}
	for _, n := range []string{"virt-api", "virt-controller", "virt-handler", "virt-launcher"} {
		env = append(env, object{"name": strings.ToUpper(strings.ReplaceAll(n, "-", "_")) + "_IMAGE", "value": kubevirtImage(n)})
	}
	c["env"] = env
	for _, p := range []string{"livenessProbe", "readinessProbe"} {
		c[p].(object)["httpGet"].(object)["port"], c[p].(object)["httpGet"].(object)["host"] = port, render.PlatformAddress
	}
	c["resources"] = object{"requests": object{"cpu": "10m", "memory": "64Mi"}}
}

// kubevirtSettings is what the operator follows when it installs the rest.
func kubevirtSettings(emulate bool, devices []object) object {
	patches := []object{}
	// Patches replace whole lists. Ports are the same inside and outside, as the
	// network is.
	add := func(kind, name string, ops ...object) {
		b, _ := json.Marshal(ops)
		patches = append(patches, object{"resourceType": kind, "resourceName": name, "type": "json", "patch": string(b)})
	}
	patch := func(kind, name string, probes []string, ports []object, args ...string) {
		port := kubevirtPorts[name]
		c := "/spec/template/spec/containers/0"
		replace := func(p string, v any) object { return object{"op": "replace", "path": p, "value": v} }
		ops := []object{
			{"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true},
			replace(c+"/args", append([]string{"--listen", render.PlatformAddress, "--port", fmt.Sprint(port), "-v", "1"}, args...)),
			replace(c+"/ports", append(ports, object{"name": "metrics", "containerPort": port, "protocol": "TCP"})),
			replace(c+"/resources/requests/memory", "64Mi"),
		}
		for _, p := range probes {
			ops = append(ops, replace(c+"/"+p+"/httpGet/port", port), object{"op": "add", "path": c + "/" + p + "/httpGet/host", "value": render.PlatformAddress})
		}
		add(kind, name, ops...)
	}
	both := []string{"livenessProbe", "readinessProbe"}
	patch("Deployment", "virt-api", both[1:], nil, "--console-server-port", fmt.Sprint(screenPort), "--subresources-only")
	// This offers disks for download, which nothing here uses. The operator insists that it
	// runs, so something that only waits stands in for it.
	replace := func(p string, v any) object {
		return object{"op": "replace", "path": "/spec/template/spec/" + p, "value": v}
	}
	add("Deployment", "virt-exportproxy", object{"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true}, replace("volumes", []object{}),
		replace("containers", []object{{"name": "exportproxy", "image": render.PauseImage, "imagePullPolicy": "Never", "securityContext": object{
			"runAsUser": 65534, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": object{"drop": []string{"ALL"}},
		}}}))
	add("Service", "virt-api", object{"op": "replace", "path": "/spec/ports/0/targetPort", "value": kubevirtPorts["virt-api"]})
	patch("Deployment", "virt-controller", both, nil, "--launcher-image", kubevirtImage("virt-launcher"))
	patch("DaemonSet", "virt-handler", both, []object{{"name": "vmstats", "containerPort": statsPort, "protocol": "TCP"}},
		"--hostname-override", "$(NODE_NAME)", "--pod-ip-address", "$(MY_POD_IP)", "--max-metric-requests", "3",
		"--console-server-port", fmt.Sprint(screenPort), "--vmstats-server-port", fmt.Sprint(statsPort), "--graceful-shutdown-seconds", "30", "--migration-cn-types", "migration")
	// This runs once, and tells the operator what to install.
	add("Job", "virt-operator-install-strategy", object{"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true})
	m := meta("kubevirt", kubevirtNamespace)
	return object{"apiVersion": "kubevirt.io/v1", "kind": "KubeVirt", "metadata": m, "spec": object{
		"imagePullPolicy":     "IfNotPresent",
		"uninstallStrategy":   "RemoveWorkloads",
		"infra":               object{"replicas": 1, "nodePlacement": object{"tolerations": always}},
		"workloads":           object{"nodePlacement": object{"tolerations": always}},
		"customizeComponents": object{"patches": patches},
		"configuration": object{
			"virtTemplateDeployment": object{"enabled": false},
			"developerConfiguration": object{"featureGates": []string{"HostDisk", "HostDevices"}, "useEmulation": emulate},
			"permittedHostDevices":   object{"usb": devices},
		},
	}}
}

// nameservers are those that x asks: the firewall, or what the DHCP server of its network
// says.
func nameservers(c model.Config, x api.VirtualMachine) ([]string, error) {
	if n, ok := model.MachineNetwork(c, x); ok {
		return []string{n.Addr().String()}, nil
	}
	l, err := Learned(x.Interface)
	return l.DNS, err
}

// machine are the objects of a virtual machine: what it does at its first start, and
// the machine itself. root is where the disks are, and dns is who answers names for it.
// plugged are the devices of the firewall for it that are connected, with their note.
func machine(c model.Config, x api.VirtualMachine, root string, dns []string, stored stored, plugged []object, note string) []object {
	bus, card := "virtio", "virtio"
	if x.Devices != nil && *x.Devices == api.VirtualMachineDevicesCommon {
		bus, card = "sata", "e1000e"
	}
	disks, volumes := []object{}, []object{}
	from := func(name, dir string, how object) {
		how["name"] = name
		disks = append(disks, how)
		volumes = append(volumes, object{"name": name, "hostDisk": object{"type": "Disk", "path": filepath.Join(dir, machines.File)}})
	}
	add := func(name, dir string, how object) { from(name, machines.Dir(root, x.Name, dir), how) }
	sizes := fmt.Sprint(model.DiskGb(x))
	add(model.MainDisk, model.MainDisk, object{"disk": object{"bus": bus}, "bootOrder": 1})
	for _, d := range model.List(x.Disks) {
		sizes += fmt.Sprint(" ", d.SizeGb)
		if s, ok := model.MachineDisk(x, d); ok {
			sizes += fmt.Sprint(" ", stored[s.ID].Generation)
			from(d.Name, diskDir(c, s), object{"disk": object{"bus": bus}, "serial": d.Name})
			continue
		}
		add(d.Name, d.Name, object{"disk": object{"bus": bus}, "serial": d.Name})
	}
	if model.Str(x.Installer) != "" {
		add(model.InstallerDisk, machines.Installer(x), object{"cdrom": object{"bus": "sata"}, "bootOrder": 2})
	}
	var out []object
	setup := firstStart(x)
	if setup != "" {
		name := x.Name + setupSuffix
		disks = append(disks, object{"name": "setup", "disk": object{"bus": bus}})
		volumes = append(volumes, object{"name": "setup", "cloudInitNoCloud": object{"secretRef": object{"name": name}}})
		out = append(out, object{"apiVersion": "v1", "kind": "Secret", "metadata": meta(name, UserNamespace), "type": "Opaque",
			"data": object{"userdata": base64.StdEncoding.EncodeToString([]byte(setup))}})
	}

	where := fmt.Sprint(x.Interface, " ", x.Address)
	if n, ok := model.MachineNetwork(c, x); ok {
		where += " " + n.String()
	}
	devices := object{
		"disks":      disks,
		"interfaces": []object{{"name": "default", "bridge": object{}, "model": card, "macAddress": model.MachineAddress(x)}},
		"rng":        object{},
		// A mouse that is where the one of the browser is.
		"inputs": []object{{"name": "tablet", "type": "tablet", "bus": "usb"}},
	}
	if model.Bool(x.Tpm) {
		devices["tpm"] = object{}
	}
	domain := object{
		"cpu":     object{"cores": model.Processors(x), "sockets": 1, "threads": 1, "model": "host-passthrough"},
		"memory":  object{"guest": fmt.Sprintf("%dMi", model.MemoryMb(x))},
		"devices": devices,
	}
	firmware := object{"bios": object{}}
	features := object{"acpi": object{}}
	switch model.Firmware(x) {
	case api.VirtualMachineFirmwareUefi:
		firmware = object{"efi": object{"secureBoot": false}}
	case api.VirtualMachineFirmwareSecureBoot:
		firmware = object{"efi": object{"secureBoot": true}}
		features["smm"] = object{}
	}
	domain["firmware"] = object{"bootloader": firmware}
	domain["features"] = features
	spec := object{
		"domain":                        domain,
		"networks":                      []object{{"name": "default", "pod": object{}}},
		"volumes":                       volumes,
		"hostname":                      x.Name,
		"terminationGracePeriodSeconds": shutdownTime,
		"tolerations":                   always,
		"dnsPolicy":                     "None",
	}
	if n, ok := model.MachineNetwork(c, x); ok {
		spec["dnsConfig"] = object{"nameservers": []string{n.Addr().String()}}
	}
	if l := model.List(x.HostDevices); len(l) > 0 {
		where += " " + strings.Join(l, " ")
	}
	b, _ := json.Marshal(spec)
	// Without the first start, which a restart does not do again. And when a DHCP server
	// names other servers for names, that is no reason to restart a machine.
	// Neither is a device that somebody plugs in: that would be like pulling the power.
	hash := digest(b, where, sizes)
	notes := object{hashNote: hash}
	if len(plugged) > 0 {
		devices["hostDevices"], notes[devicesNote] = plugged, note
	}
	spec["dnsConfig"] = object{"nameservers": dns}
	// Each processor of the machine gets a queue of its own, or one would handle all its
	// packets. Not worth a restart either, so it counts from the next one.
	if card == "virtio" && model.Processors(x) > 1 {
		devices["networkInterfaceMultiqueue"] = true
	}
	return append(out, object{"apiVersion": "kubevirt.io/v1", "kind": "VirtualMachine", "metadata": meta(x.Name, UserNamespace), "spec": object{
		"runStrategy": "Always",
		"template": object{
			"metadata": object{"labels": object{appLabel: x.Name, managedBy: owner}, "annotations": notes},
			"spec":     spec,
		},
	}})
}

// firstStart is what cloud-init in the machine gets, or nothing.
func firstStart(x api.VirtualMachine) string {
	user, more := model.Str(x.Login), model.Str(x.Setup)
	if user == "" && more == "" && model.Str(x.Image) == "" {
		return ""
	}
	c := object{"hostname": x.Name, "manage_etc_hosts": true}
	if user != "" {
		u := object{"name": user, "sudo": "ALL=(ALL) NOPASSWD:ALL", "shell": "/bin/bash", "lock_passwd": model.Str(x.Password) == ""}
		if k := model.List(x.SshKeys); len(k) > 0 {
			u["ssh_authorized_keys"] = k
		}
		c["users"] = []object{u}
		if p := model.Str(x.Password); p != "" {
			c["ssh_pwauth"] = true
			c["chpasswd"] = object{"expire": false, "users": []object{{"name": user, "password": p, "type": "text"}}}
		}
	}
	// JSON is YAML too, and leaves no doubt about quotes.
	b, _ := json.Marshal(c)
	own := "#cloud-config\n" + string(b) + "\n"
	if more == "" {
		return own
	}
	var out bytes.Buffer
	w := multipart.NewWriter(&out)
	// The same text has to come out each time, or the object would change. The parts are
	// base64, which has no dashes, so this cannot be in them.
	_ = w.SetBoundary("-kuvryn-guard-")
	fmt.Fprintf(&out, "Content-Type: multipart/mixed; boundary=%q\nMIME-Version: 1.0\n\n", w.Boundary())
	for _, p := range []string{own, more} {
		kind := "text/cloud-config"
		if strings.HasPrefix(p, "#!") {
			kind = "text/x-shellscript"
		}
		part, _ := w.CreatePart(textproto.MIMEHeader{"Content-Type": {kind + `; charset="utf-8"`}, "Content-Transfer-Encoding": {"base64"}})
		e := base64.StdEncoding.EncodeToString([]byte(p))
		for len(e) > 76 {
			fmt.Fprintln(part, e[:76])
			e = e[76:]
		}
		fmt.Fprintln(part, e)
	}
	_ = w.Close()
	return out.String()
}

// vm and vmi are the parts of their state that are shown: the machine, and each time it
// runs.
type vm struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Status struct {
		Printable  string `json:"printableStatus"`
		Conditions []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"conditions"`
	} `json:"status"`
}

type vmi struct {
	Metadata struct {
		Name     string            `json:"name"`
		Notes    map[string]string `json:"annotations"`
		Deleting *time.Time        `json:"deletionTimestamp"`
	} `json:"metadata"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

func list[T any](ctx context.Context, c *client, kind, namespace string) ([]T, error) {
	var l struct {
		Items []T `json:"items"`
	}
	return l.Items, c.do(ctx, http.MethodGet, resource(kind, namespace), nil, &l)
}

// kubevirt asks whether KubeVirt is there, is being deleted, and is ready to take machines.
func (c *client) kubevirt(ctx context.Context) (there, leaving, ready bool, err error) {
	var k struct {
		Metadata struct {
			Deleting *time.Time `json:"deletionTimestamp"`
		} `json:"metadata"`
		Status struct {
			Phase   string `json:"phase"`
			Version string `json:"observedKubeVirtVersion"`
		} `json:"status"`
	}
	err = c.do(ctx, http.MethodGet, resource("KubeVirt", kubevirtNamespace)+"/kubevirt", nil, &k)
	if errors.Is(err, errNotThere) {
		return false, false, false, nil
	}
	leaving = k.Metadata.Deleting != nil
	return err == nil, leaving, !leaving && k.Status.Phase == "Deployed", err
}

// screen opens the screen of a running machine.
func (c *client) screen(ctx context.Context, name string) (*websocket.Conn, error) {
	conn, resp, err := websocket.Dial(ctx, c.base+subresources+name+"/vnc", &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: c.http.Transport}, Subprotocols: []string{"plain.kubevirt.io"}})
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	return conn, err
}
