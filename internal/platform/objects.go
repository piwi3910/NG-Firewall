package platform

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/deviceplugin"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Our modules are in a namespace of their own. Nothing in the configuration
// can name it, and only kvguardd and root on the firewall have access to
// Kubernetes at all.
const (
	SystemNamespace = "ngfw-system"
	UserNamespace   = "containers"
	managedBy       = "app.kubernetes.io/managed-by"
	appLabel        = "app.kubernetes.io/name"
	owner           = "ngfwd"
	hashNote        = "ngfw.local/configuration"
	// modulePriority makes modules the last that the kernel ends when containers need
	// more memory than they have together. Those of the user go first.
	modulePriority = "system-node-critical"
	// ownLayer is how much a container may write outside its volumes.
	ownLayer = "5Gi"
)

type object = map[string]any

func meta(name, namespace string) object {
	m := object{"name": name, "labels": object{managedBy: owner, appLabel: name}}
	if namespace != "" {
		m["namespace"] = namespace
	}
	return m
}

// base are the objects that everything else needs.
func base() []object {
	return append([]object{
		{"apiVersion": "v1", "kind": "Namespace", "metadata": meta(SystemNamespace, "")},
		{"apiVersion": "v1", "kind": "Namespace", "metadata": meta(UserNamespace, "")},
	}, guard()...)
}

// fileHash changes when one of the files does, so that a container that only
// reads them at its start is replaced.
func fileHash(paths ...string) string {
	h := sha256.New()
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		fmt.Fprintf(h, "%s %d\n", p, len(b))
		h.Write(b)
	}
	return fmt.Sprintf("%x", h.Sum(nil))[:16]
}

func digest(b []byte, more ...string) string {
	h := sha256.New()
	h.Write(b)
	for _, s := range more {
		io.WriteString(h, s)
	}
	return fmt.Sprintf("%x", h.Sum(nil))[:16]
}

// workload runs one copy of pod. extra changes when the pod has to be replaced
// for a reason that its own description does not show.
func workload(kind, name, namespace, extra string, spec object, pod object) object {
	labels := object{appLabel: name, managedBy: owner}
	b, _ := json.Marshal(pod)
	hash := digest(b, extra)
	all := object{
		"replicas": 1,
		"selector": object{"matchLabels": object{appLabel: name}},
		"template": object{
			"metadata": object{"labels": labels, "annotations": object{hashNote: hash}},
			"spec":     pod,
		},
	}
	for k, v := range spec {
		all[k] = v
	}
	return object{"apiVersion": "apps/v1", "kind": kind, "metadata": meta(name, namespace), "spec": all}
}

// always lets a container run while Kubernetes has doubts about the machine.
var always = []object{{"operator": "Exists"}}

func ips(m api.IpsMode, image string) object {
	config := render.IpsConfigFile(m)
	mount := func(name, p string, readOnly bool) object {
		return object{"name": name, "mountPath": p, "readOnly": readOnly}
	}
	host := func(name, p, kind string) object {
		return object{"name": name, "hostPath": object{"path": p, "type": kind}}
	}
	return workload("Deployment", "ips-"+string(m), SystemNamespace, fileHash(config), object{
		// Only one engine can read from a queue.
		"strategy": object{"type": "Recreate"},
	}, object{
		"hostNetwork":                   true,
		"automountServiceAccountToken":  false,
		"enableServiceLinks":            false,
		"priorityClassName":             modulePriority,
		"tolerations":                   always,
		"terminationGracePeriodSeconds": 10,
		"containers": []object{{
			"name":            "suricata",
			"image":           image,
			"imagePullPolicy": "Never",
			"args":            render.IpsArguments(m),
			"resources":       object{"requests": object{"memory": "64Mi", "cpu": "200m"}},
			"securityContext": object{
				"readOnlyRootFilesystem":   true,
				"allowPrivilegeEscalation": false,
				"capabilities":             object{"drop": []string{"ALL"}, "add": []string{"NET_ADMIN"}},
				"seccompProfile":           object{"type": "RuntimeDefault"},
			},
			"volumeMounts": []object{mount("config", config, true), mount("rules", render.IpsRulesDir, true), mount("run", render.IpsRunDir, false), mount("cache", render.IpsCacheDir(string(m)), false)},
		}},
		"volumes": []object{host("config", config, "File"), host("rules", render.IpsRulesDir, "Directory"), host("run", render.IpsRunDir, "Directory"), host("cache", render.IpsCacheDir(string(m)), "DirectoryOrCreate")},
	})
}

// volumeDir names the directory of a volume: /a/b is in a_b. If the container
// also has /a_b, that one gets another name, so they do not share their files.
func volumeDir(all []string, d string) string {
	name := func(s string) string { return strings.ReplaceAll(strings.Trim(s, "/"), "/", "_") }
	if strings.Contains(d, "_") && slices.ContainsFunc(all, func(o string) bool { return o != d && name(o) == name(d) }) {
		d = strings.NewReplacer("%", "%25", "_", "%5F").Replace(d)
	}
	return name(d)
}

// companionDir is where a companion keeps its volumes, in the directory of its
// container. No volume has a colon in its name.
func companionDir(name string) string { return "companion:" + name }

// sharedDir is where a pod keeps a directory that several of its containers use.
func sharedDir(name string) string { return "shared:" + name }

// volumePath is the directory on the firewall for the volume d of x. dir has the data
// of the pod, whose main container is called pod.
func volumePath(x api.ContainerCompanion, pod, dir, d string) string {
	if x.Name != pod {
		dir = path.Join(dir, companionDir(x.Name))
	}
	return path.Join(dir, volumeDir(model.List(x.Volumes), d))
}

// program describes one container of a pod. dir has the data of the pod, and what it
// uses of the firewall is added to volumes. disks are those on storage profiles, and
// devices are those that Kubernetes hands out.
func program(x api.ContainerCompanion, pod, dir string, disks []networkDisk, volumes *[]object, devices map[string]bool) object {
	env, mounts := []object{}, []object{}
	for _, e := range model.List(x.Environment) {
		env = append(env, object{"name": e.Name, "value": e.Value})
	}
	volume := func(at, kind string) string {
		for _, v := range *volumes {
			if v["hostPath"].(object)["path"] == at {
				return v["name"].(string)
			}
		}
		name := fmt.Sprintf("volume-%d", len(*volumes))
		*volumes = append(*volumes, object{"name": name, "hostPath": object{"path": at, "type": kind}})
		return name
	}
	for _, d := range model.List(x.Volumes) {
		mounts = append(mounts, object{"name": volume(volumePath(x, pod, dir, d), "DirectoryOrCreate"), "mountPath": d})
	}
	for _, d := range model.List(x.SharedDirectories) {
		m := object{"name": volume(path.Join(dir, sharedDir(d.Name)), "DirectoryOrCreate"), "mountPath": d.Path}
		if s := model.Str(d.Directory); s != "" {
			// Kubernetes looks that no link in there leads out of the directory. In a path
			// of ours, a container could put one to the files of the firewall.
			m["subPath"] = s
		}
		if model.Bool(d.ReadOnly) {
			m["readOnly"] = true
		}
		mounts = append(mounts, m)
	}
	for _, d := range disks {
		if d.Part != x.Name && (d.Part != "" || x.Name != pod) {
			continue
		}
		// Only Directory: while the NAS is away there is none, and nothing may be written
		// to the firewall in its place.
		m := object{"name": volume(d.dir, "Directory"), "mountPath": d.Path}
		if d.ReadOnly {
			m["readOnly"] = true
		}
		mounts = append(mounts, m)
	}
	for _, f := range model.List(x.Files) {
		mounts = append(mounts, object{"name": volume(path.Join(containerFiles, pod, fileName(f)), "File"), "mountPath": f.Path, "readOnly": true})
	}
	if bluetooth(x, devices) {
		mounts = append(mounts, object{"name": volume(render.BluetoothDir, "Directory"), "mountPath": "/run/dbus", "readOnly": true})
		const address = "DBUS_SYSTEM_BUS_ADDRESS"
		if !slices.ContainsFunc(env, func(e object) bool { return e["name"] == address }) {
			env = append(env, object{"name": address, "value": "unix:path=/run/dbus/" + render.BluetoothSocket})
		}
	}
	security := object{
		"privileged":     false,
		"seccompProfile": object{"type": "RuntimeDefault"},
		// Without it, a container cannot pretend to be another device.
		"capabilities": object{"drop": []string{"NET_RAW"}},
	}
	if x.User != nil {
		security["runAsUser"] = *x.User
	}
	if x.Group != nil {
		security["runAsGroup"] = *x.Group
	}
	if model.Bool(x.ReadOnly) {
		security["readOnlyRootFilesystem"] = true
	}
	container := object{
		"name":            x.Name,
		"image":           x.Image,
		"env":             env,
		"volumeMounts":    mounts,
		"securityContext": security,
	}
	for key, l := range map[string][]string{"command": model.List(x.Command), "args": model.List(x.Arguments)} {
		if len(l) == 0 {
			continue
		}
		// Kubernetes replaces $(NAME) in them, others do not.
		parts := make([]string, len(l))
		for i, a := range l {
			parts[i] = strings.ReplaceAll(a, "$(", "$$(")
		}
		container[key] = parts
	}
	if d := model.Str(x.WorkingDirectory); d != "" {
		container["workingDir"] = d
	}
	memory := mostMemory()
	if x.MemoryMb != nil {
		memory = *x.MemoryMb
	}
	limits := object{"memory": fmt.Sprintf("%dMi", memory), "ephemeral-storage": ownLayer}
	for _, d := range model.List(x.HostDevices) {
		if devices[d.Device] {
			// Kubernetes gives each device to one only, and asks us for its files.
			limits[deviceplugin.Domain+d.Device] = "1"
		}
	}
	container["resources"] = object{"limits": limits, "requests": object{"memory": "16Mi", "ephemeral-storage": "0"}}
	return container
}

// bluetooth reports whether x has a device that Kubernetes does not hand out, because
// BlueZ on the firewall shares it.
func bluetooth(x api.ContainerCompanion, devices map[string]bool) bool {
	return slices.ContainsFunc(model.List(x.HostDevices), func(d api.ContainerDevice) bool { return !devices[d.Device] })
}

// userContainer runs a container of the user and its companions, which make one
// pod. Its root is an unprivileged user on the firewall, and it has no way to reach
// Kubernetes. plugged says since when a device is connected.
func userContainer(c model.Config, x api.Container, stored stored, plugged func(device string) string) object {
	devices := map[string]bool{}
	for _, d := range taken(c) {
		devices[d.Name] = true
	}
	volumes := []object{}
	dir := path.Join(render.VolumesDir, x.Name)
	disks := networkDisks(c, x)
	container := program(model.MainProgram(x), x.Name, dir, disks, &volumes, devices)
	gateway := ""
	where := ""
	if n, ok := model.ContainerNetwork(c, x); ok {
		gateway = n.Addr().String()
		a, _ := netip.ParseAddr(x.Address)
		where = fmt.Sprintf("%s %s %s", x.Interface, netip.PrefixFrom(a, n.Bits()), gateway)
		if h := model.Str(x.HostPart); h != "" {
			where += " " + h
		}
	}
	// A change of these, also of how many the port has, takes them away from the pod.
	for _, f := range render.Attachments(c)[render.PodName(x.Name)].Functions {
		where += fmt.Sprintf(" %+v", f)
	}
	// Kubernetes starts these one after the other before the container, and keeps
	// those running that always start again. So a companion is there when something
	// waits for it, and stops after the container that uses it.
	first := []object{}
	for _, y := range model.Companions(x) {
		p := program(y, x.Name, dir, disks, &volumes, devices)
		if !model.Bool(y.Once) {
			p["restartPolicy"] = "Always"
		}
		first = append(first, p)
	}
	volumes = append(volumes, sharedMemory(x.MemoryMb, append(slices.Clone(first), container))...)
	if a, err := netip.ParseAddrPort(model.Str(x.WaitFor)); err == nil {
		first = append(first, object{
			"name": model.WaitName, "image": render.PauseImage, "imagePullPolicy": "Never", "args": []string{"wait", a.Addr().String(), fmt.Sprint(a.Port())},
			"securityContext": object{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": object{"drop": []string{"ALL"}}},
		})
	}
	for _, y := range append(model.Companions(x), model.MainProgram(x)) {
		for _, d := range model.List(y.HostDevices) {
			if devices[d.Device] {
				where += fmt.Sprintf(" %s %s=%s", d.Device, model.Str(d.Path), plugged(d.Device))
			}
		}
	}
	pod := object{
		"hostUsers": false,
		// Lets programs ping without raw sockets.
		"securityContext":              object{"sysctls": []object{{"name": "net.ipv4.ping_group_range", "value": "0 65535"}}},
		"automountServiceAccountToken": false,
		"enableServiceLinks":           false,
		"tolerations":                  always,
		"dnsPolicy":                    "None",
		"dnsConfig":                    object{"nameservers": []string{gateway}},
		"initContainers":               first,
		"containers":                   []object{container},
		"volumes":                      volumes,
	}
	if l := hostAliases(x); len(l) > 0 {
		pod["hostAliases"] = l
	}
	shares := model.HostUsers(c, x)
	if shares {
		// Linux cannot translate the owners of files on a share, which a pod with users of
		// its own needs. So these are kept away from what root could do.
		pod["hostUsers"] = true
		for _, p := range append(first, container) {
			restrict(p)
		}
	}
	// A mount that was made again is not in a pod that runs already.
	for _, d := range disks {
		where += fmt.Sprint(" ", stored[d.ID].Generation)
	}
	w := workload("StatefulSet", x.Name, UserNamespace, where, object{
		"serviceName": x.Name,
		// The manager removes a pod that is out of date. Kubernetes itself would
		// wait forever for a pod that never became ready.
		"updateStrategy":      object{"type": "OnDelete"},
		"podManagementPolicy": "Parallel",
	}, pod)
	if shares {
		w["spec"].(object)["template"].(object)["metadata"].(object)["labels"].(object)[hostUsersLabel] = "true"
	}
	return w
}

// sharedMemory gives the programs of a pod half of its memory at /dev/shm, as Linux does
// outside containers. Kubernetes has 64 MB there and no setting for it, which is too little
// for recorders that keep the pictures of cameras in it. What they use counts as
// their memory, so it needs no setting here either.
func sharedMemory(memoryMb *int, programs []object) []object {
	const at, name, least = "/dev/shm", "shared-memory", 64
	if memoryMb == nil || *memoryMb/2 <= least {
		return nil
	}
	for _, p := range programs {
		mounts := p["volumeMounts"].([]object)
		if slices.ContainsFunc(mounts, func(m object) bool { return m["mountPath"] == at }) {
			return nil // the user has something else there
		}
	}
	for _, p := range programs {
		p["volumeMounts"] = append(p["volumeMounts"].([]object), object{"name": name, "mountPath": at})
	}
	return []object{{"name": name, "emptyDir": object{"medium": "Memory", "sizeLimit": fmt.Sprintf("%dMi", *memoryMb/2)}}}
}

// hostAliases are the names that only this pod knows, by their address.
func hostAliases(x api.Container) []object {
	var out []object
	for _, h := range model.List(x.Hosts) {
		i := slices.IndexFunc(out, func(o object) bool { return o["ip"] == h.Address })
		if i < 0 {
			out = append(out, object{"ip": h.Address, "hostnames": []string{h.Name}})
			continue
		}
		out[i]["hostnames"] = append(out[i]["hostnames"].([]string), h.Name)
	}
	return out
}

// workloads lists what has to run for c. image finds the image of a module, and
// plugged says since when a device is connected. A container whose disks are not in stored
// has to wait for them.
func workloads(c model.Config, image func(module string) string, stored stored, plugged func(device string) string) []object {
	var out []object
	for _, m := range model.IpsModes(c) {
		out = append(out, ips(m, image("ips")))
	}
	if model.DnsFiltering(c) {
		out = append(out, dnsFilter(image("dns-filter"))...)
	}
	if model.Scans(c) {
		out = append(out, antivirus(image("antivirus")))
	}
	if _, on := model.AiGateway(c); on {
		out = append(out, aiGateway(c, image("ai-gateway"), render.AiGatewaySecrets)...)
	}
	for _, x := range model.Containers(c) {
		if !model.Bool(x.Disabled) && stored.waiting(model.DisksOf(x)) == "" {
			out = append(out, userContainer(c, x, stored, plugged))
		}
	}
	return out
}
