package catalog

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/compose"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Files for Kubernetes become ordinary settings of the firewall, not objects in its
// Kubernetes: so the commit, its undo, the policies and the address plan cover them,
// and nothing in a file can give a container more rights than one made by hand. What
// has no counterpart is refused, because a program that silently lacks a part of its
// description fails in ways that nobody can explain.

// These start the description of what a file or chart made. What it was made for
// follows, such as Service default/wiki, and only that may change it again.
const (
	fromFile    = "From a Kubernetes file, "
	fromCompose = "From a Docker Compose file, "
	fromChart   = "From a Helm chart, "
)

// mark is the description of what was made for an object in a file.
func mark(from, kind, space, name string, more ...string) *string {
	s := from + kind + " " + space + "/" + name
	for _, x := range more {
		s += ", " + x
	}
	return &s
}

// ownerOf returns mark without more, or nothing for what no file made.
func ownerOf(description *string) string {
	for _, from := range []string{fromFile, fromCompose, fromChart} {
		if rest, ok := strings.CutPrefix(model.Str(description), from); ok {
			owner, _, _ := strings.Cut(rest, ", ")
			return from + owner
		}
	}
	return ""
}

// objectOf takes the owner apart into what made it, and the kind, namespace and name of
// the object.
func objectOf(owner string) (from, kind, space, name string) {
	from, rest, _ := strings.Cut(owner, ", ")
	kind, rest, _ = strings.Cut(rest, " ")
	space, name, _ = strings.Cut(rest, "/")
	return from + ", ", kind, space, name
}

func (p kubePod) owner() string     { return ownerOf(p.container.Description) }
func (s kubeService) owner() string { return *mark(s.from, "Service", s.space, s.name) }
func (x kubeIngress) owner() string { return *mark(x.from, "Ingress", x.space, x.name) }

// brief returns s, or something like it if that is too long for a name.
func brief(s string) string {
	if len(s) <= 31 {
		return s
	}
	return fmt.Sprintf("%s-%x", strings.TrimRight(s[:22], "-"), sha256.Sum256([]byte(s)))[:31]
}

type object = map[string]any

type kube struct {
	text string
	// from is what this is. project is the name of a whole that only this file makes, for
	// Docker Compose and Helm: what the file no longer has goes.
	from     string
	project  string
	more     string // what the descriptions of containers say besides
	problems []string
	notes    []string
	values   map[string]map[string]string // of ConfigMap and Secret, by kind, namespace and name
	pods     []kubePod
	services []kubeService
	ingress  []kubeIngress
	claims   map[string]string // who uses a PersistentVolumeClaim
	at       map[string]bool   // addresses that the containers of the file have or had
	all      bool              // everything of a project goes, also what its file does not tell
	gone     map[string]bool   // those of containers that the file no longer has
}

type kubePod struct {
	space     string
	names     []string // by which the other pods of a project find it
	labels    map[string]string
	ports     map[string]int
	container api.Container
	ready     *kubeProbe
}

// kubeProbe is a page that answers once the program can work.
type kubeProbe struct {
	path      string
	port      kubePort
	encrypted bool
	used      bool
}

type kubePort struct {
	name     string
	protocol string
	port     int
	target   int // 0 when it is called targetName
	named    string
}

type kubeService struct {
	from        string
	space, name string
	selector    map[string]string
	ports       []kubePort
	balanced    bool
	address     string
}

type kubeRule struct {
	host, path, service string
	port                int
	portName            string
}

type kubeIngress struct {
	from        string
	space, name string
	rules       []kubeRule
	tls         map[string]string // host to the name of the secret
	encrypted   bool              // the servers speak https
}

func (k *kube) problem(format string, a ...any) {
	if s := fmt.Sprintf(format, a...); !slices.Contains(k.problems, s) {
		k.problems = append(k.problems, s)
	}
}

func (k *kube) tell(format string, a ...any) {
	if s := fmt.Sprintf(format, a...); !slices.Contains(k.notes, s) {
		k.notes = append(k.notes, s)
	}
}

// only reports the settings in o that are not in known.
func (k *kube) only(at string, o object, known string) {
	words := strings.Fields(known)
	var more []string
	for n, v := range o {
		if !slices.Contains(words, n) && says(v) {
			more = append(more, n)
		}
	}
	slices.Sort(more)
	for _, n := range more {
		k.problem("%s: %s is not possible on this firewall", at, n)
	}
}

// says reports whether a setting asks for something. Charts write down much that they
// do not want.
func says(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case object:
		return len(v) > 0
	}
	return true
}

func part(o object, name string) object { x, _ := o[name].(object); return x }

func list(o object, name string) []object {
	l, _ := o[name].([]any)
	var out []object
	for _, x := range l {
		if m, ok := x.(object); ok {
			out = append(out, m)
		}
	}
	return out
}

func word(o object, name string) string {
	switch v := o[name].(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

func words(o object, name string) map[string]string {
	out := map[string]string{}
	for n := range part(o, name) {
		out[n] = word(part(o, name), n)
	}
	return out
}

func number(o object, name string) (int, bool) { n, ok := o[name].(int); return n, ok }

// read sorts the parts of the file.
func (k *kube) read() {
	d := yaml.NewDecoder(strings.NewReader(k.text))
	var parts []object
	for {
		var o object
		if err := d.Decode(&o); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			k.problem("This is no Kubernetes file: %s", strings.TrimPrefix(err.Error(), "yaml: "))
			return
		}
		switch {
		case o == nil:
		case word(o, "kind") == "List":
			parts = append(parts, list(o, "items")...)
		default:
			parts = append(parts, o)
		}
	}
	if len(parts) == 0 {
		k.problem("The file is empty")
	}
	parts = slices.DeleteFunc(parts, func(o object) bool {
		return strings.Contains(words(part(o, "metadata"), "annotations")["helm.sh/hook"], "test")
	})
	if k.project != "" {
		for _, o := range parts {
			if m := part(o, "metadata"); m != nil && word(m, "namespace") == "" {
				m["namespace"] = k.project
			}
		}
	}
	// Settings first, because they can come after what uses them.
	for _, o := range parts {
		kind := word(o, "kind")
		if kind != "ConfigMap" && kind != "Secret" {
			continue
		}
		values := words(o, "data")
		if kind == "Secret" {
			for n, v := range values {
				b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
				if err != nil {
					k.problem("%s: %s is not in base64", title(o), n)
				}
				values[n] = string(b)
			}
			for n, v := range words(o, "stringData") {
				values[n] = v
			}
		}
		k.values[kind+" "+space(o)+"/"+name(o)] = values
	}
	for _, o := range parts {
		switch kind := word(o, "kind"); kind {
		case "ConfigMap", "Secret", "Namespace", "PersistentVolumeClaim":
		case "Pod":
			k.pod(o, part(o, "metadata"), part(o, "spec"), nil)
		case "Deployment", "StatefulSet", "DaemonSet":
			spec := part(o, "spec")
			k.only(title(o), spec, "replicas selector template strategy updateStrategy serviceName revisionHistoryLimit minReadySeconds progressDeadlineSeconds podManagementPolicy volumeClaimTemplates persistentVolumeClaimRetentionPolicy")
			t := part(spec, "template")
			k.pod(o, part(t, "metadata"), part(t, "spec"), list(spec, "volumeClaimTemplates"))
			if n, ok := number(spec, "replicas"); ok && n == 0 && len(k.pods) > 0 {
				k.pods[len(k.pods)-1].container.Disabled = model.Ptr(true)
			} else if n > 1 {
				k.tell("%s runs once, not %d times, because this is a single machine.", name(o), n)
			}
		case "Service":
			k.service(o)
		case "Ingress":
			k.route(o)
		case "ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding":
			k.tell("Its programs get no access to Kubernetes itself, so what the file says about accounts and roles has no effect.")
		case "NetworkPolicy":
			k.tell("The NetworkPolicy %s has no effect. The policies of this firewall decide who reaches what.", name(o))
		case "PodDisruptionBudget", "HorizontalPodAutoscaler", "VerticalPodAutoscaler", "PriorityClass", "LimitRange", "ResourceQuota", "StorageClass",
			"ServiceMonitor", "PodMonitor", "PrometheusRule", "IngressClass":
			k.tell("%s has no effect here.", title(o))
		case "":
			k.problem("A part of the file has no kind")
		default:
			k.problem("%s: this kind is not possible on this firewall", title(o))
		}
	}
}

func name(o object) string { return word(part(o, "metadata"), "name") }

func space(o object) string {
	if s := word(part(o, "metadata"), "namespace"); s != "" {
		return s
	}
	return "default"
}

func title(o object) string { return word(o, "kind") + " " + name(o) }

func (k *kube) pod(o, meta, spec object, claims []object) {
	at := title(o)
	k.only(at, spec, "containers initContainers volumes securityContext restartPolicy terminationGracePeriodSeconds dnsPolicy serviceAccountName serviceAccount automountServiceAccountToken enableServiceLinks nodeSelector affinity tolerations topologySpreadConstraints priorityClassName hostname schedulerName hostAliases imagePullSecrets dnsConfig preemptionPolicy overhead readinessGates hostUsers")
	if says(spec["imagePullSecrets"]) {
		k.tell("The firewall downloads images without signing in, so those of %s have to be public.", name(o))
	}
	if s := word(spec, "serviceAccountName"); s != "" && s != "default" {
		k.tell("Its programs get no access to Kubernetes itself, so what the file says about accounts and roles has no effect.")
	}
	secure := part(spec, "securityContext")
	k.only(at+": securityContext", secure, "runAsUser runAsGroup runAsNonRoot fsGroup fsGroupChangePolicy seccompProfile supplementalGroups")
	p := kubePod{space: space(o), labels: words(meta, "labels"), ports: map[string]int{}}
	volumes := map[string]string{} // what each one is, for somebody who uses it
	files := map[string]map[string]string{}
	for _, v := range claims {
		volumes[name(v)] = "own"
	}
	for _, v := range list(spec, "volumes") {
		n := word(v, "name")
		switch {
		case v["persistentVolumeClaim"] != nil:
			volumes[n] = "claim " + space(o) + "/" + word(part(v, "persistentVolumeClaim"), "claimName")
		case v["emptyDir"] != nil, v["ephemeral"] != nil:
			volumes[n] = "own"
		case v["configMap"] != nil || v["secret"] != nil || v["projected"] != nil:
			volumes[n], files[n] = "files", k.files(at, space(o), v)
		default:
			for kind := range v {
				if kind != "name" {
					k.problem("%s: the volume %s is a %s. Only directories for data, ConfigMaps and Secrets are possible", at, n, kind)
				}
			}
			volumes[n] = ""
		}
	}
	mounts := k.share(o, spec, volumes)
	mounts.files = files
	var all []api.ContainerCompanion
	var ready []*kubeProbe
	main := 0
	inits := list(spec, "initContainers")
	for n, x := range append(slices.Clone(inits), list(spec, "containers")...) {
		if n >= len(inits) && (len(all) == len(inits) || word(x, "name") == name(o)) {
			main = len(all)
		}
		c := k.program(o, x, secure, mounts, p.ports)
		if n < len(inits) && word(x, "restartPolicy") != "Always" {
			c.Once = model.Ptr(true)
		}
		all = append(all, c)
		for _, n := range []string{"livenessProbe", "startupProbe"} {
			if x[n] != nil {
				k.tell("The %s of %s has no effect. The firewall starts a program again when it ends, not when it stops answering.", n, word(x, "name"))
			}
		}
		ready = append(ready, probe(part(x, "readinessProbe")))
	}
	if main >= len(all) {
		k.problem("%s has no containers", at)
		return
	}
	p.ready = ready[main]
	for n, r := range ready {
		if n != main && r != nil {
			k.tell("The readinessProbe of %s has no effect.", all[n].Name)
		}
	}
	m := all[main]
	all = slices.Delete(all, main, main+1)
	p.container = container(m)
	p.container.Name, p.container.Description = brief(name(o)), mark(k.from, "pod", space(o), name(o), k.about()...)
	var hosts []api.ContainerHost
	for _, h := range list(spec, "hostAliases") {
		l, _ := h["hostnames"].([]any)
		for _, n := range l {
			hosts = append(hosts, api.ContainerHost{Name: strings.ToLower(fmt.Sprint(n)), Address: word(h, "ip")})
		}
	}
	if hosts != nil {
		p.container.Hosts = &hosts
	}
	if len(all) > 0 {
		p.container.Companions = &all
	}
	if slices.ContainsFunc(k.pods, func(x kubePod) bool { return x.container.Name == p.container.Name }) {
		k.problem("%s: two programs in this file have this name", at)
	}
	k.pods = append(k.pods, p)
}

// container is the main one of a pod, with what m says about its program.
func container(m api.ContainerCompanion) api.Container {
	return api.Container{Image: m.Image, User: m.User, Group: m.Group, Command: m.Command, Arguments: m.Arguments, WorkingDirectory: m.WorkingDirectory, Environment: m.Environment,
		Files: m.Files, Volumes: m.Volumes, SharedDirectories: m.SharedDirectories, ReadOnly: m.ReadOnly, MemoryMb: m.MemoryMb, Address: Auto}
}

func (k *kube) about() []string {
	if k.more == "" {
		return nil
	}
	return []string{k.more}
}

// files reads a volume with the contents of ConfigMaps and Secrets, by their path in it.
func (k *kube) files(at, space string, v object) map[string]string {
	out := map[string]string{}
	sources := []object{v}
	if p := part(v, "projected"); p != nil {
		sources = list(p, "sources")
	}
	for _, s := range sources {
		kind, ref, n := "ConfigMap", part(s, "configMap"), ""
		if ref == nil {
			if kind, ref = "Secret", part(s, "secret"); ref == nil {
				k.tell("Its programs get no access to Kubernetes itself, so what the file says about accounts and roles has no effect.")
				continue
			}
			n = word(ref, "secretName")
		}
		if n == "" {
			n = word(ref, "name")
		}
		values, ok := k.values[kind+" "+space+"/"+n]
		if !ok && ref["optional"] != true {
			k.problem("%s: the file has no %s %s", at, kind, n)
		}
		items := list(ref, "items")
		if len(items) == 0 {
			for n, v := range values {
				out[n] = v
			}
		}
		for _, i := range items {
			text, found := values[word(i, "key")]
			if ok && !found && ref["optional"] != true {
				k.problem("%s: the file has no %s %s %s", at, kind, n, word(i, "key"))
			}
			if p := path.Clean("/" + word(i, "path")); found {
				out[p[1:]] = text
			}
		}
	}
	return out
}

// kubeMounts is what the volumes of a pod are.
type kubeMounts struct {
	volumes map[string]string            // what each is
	files   map[string]map[string]string // the contents of those with files
	shared  map[string]string            // the name of the directory for those that several use
}

// share finds the volumes that need a directory with a name: those that are in several
// places, or that somebody may only read. The others stay as they are, because their data
// is where it was before this firewall knew shared directories.
func (k *kube) share(o, spec object, volumes map[string]string) kubeMounts {
	out := kubeMounts{volumes: volumes, shared: map[string]string{}}
	places := map[string]map[string]int{} // by what the volume is, the directories in it
	what := func(n string) string {
		if strings.HasPrefix(volumes[n], "claim ") {
			return volumes[n]
		}
		return n
	}
	names, limited := map[string]string{}, map[string]bool{}
	for _, x := range append(list(spec, "initContainers"), list(spec, "containers")...) {
		for _, v := range list(x, "volumeMounts") {
			n := what(word(v, "name"))
			if places[n] == nil {
				places[n], names[n] = map[string]int{}, shareName(word(v, "name"))
			}
			places[n][strings.Trim(word(v, "subPath"), "/")]++
			limited[n] = limited[n] || v["readOnly"] == true
		}
	}
	for v, is := range volumes {
		n := what(v)
		several := limited[n] || k.project != "" || len(places[n]) > 1 && places[n][""] > 0
		for _, times := range places[n] {
			several = several || times > 1
		}
		if several && places[n] != nil && is != "files" {
			out.shared[v] = names[n]
		}
		// Others can only share a claim with this one in the same pod.
		if strings.HasPrefix(is, "claim ") && places[n] != nil {
			if other := k.claims[is]; other != "" && other != name(o) {
				k.problem("%s: the volume %s is also used by %s, and they can only share data in one pod on this firewall", title(o), v, other)
			}
			k.claims[is] = name(o)
		}
	}
	return out
}

var notInNameRE = regexp.MustCompile(`[^a-z0-9-]+`)

// shareName makes the name of a shared directory of s. What does not fit gets a part that
// tells it from others.
func shareName(s string) string {
	clean := strings.Trim(notInNameRE.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if clean == s && len(s) <= 31 {
		return s
	}
	return strings.Trim(fmt.Sprintf("%s-%x", clean[:min(len(clean), 22)], sha256.Sum256([]byte(s)))[:min(len(clean), 22)+7], "-")
}

// probe reads a readinessProbe. Only one that asks for a page has a path.
func probe(o object) *kubeProbe {
	if o == nil {
		return nil
	}
	h := part(o, "httpGet")
	out := &kubeProbe{encrypted: strings.EqualFold(word(h, "scheme"), "HTTPS")}
	if out.port.target, _ = number(h, "port"); out.port.target == 0 {
		out.port.named = word(h, "port")
	}
	if h != nil && h["httpHeaders"] == nil && h["host"] == nil {
		if out.path = word(h, "path"); out.path == "" {
			out.path = "/"
		}
	}
	return out
}

var variableRE = regexp.MustCompile(`\$\$|\$\(([A-Za-z_][A-Za-z0-9_.-]*)\)`)

// program reads one container of o.
func (k *kube) program(o, x, pod object, mounts kubeMounts, ports map[string]int) api.ContainerCompanion {
	at := title(o)
	if n := word(x, "name"); n != name(o) {
		at += ", container " + n
	}
	k.only(at, x, "name image imagePullPolicy command args workingDir lifecycle env envFrom ports resources volumeMounts securityContext livenessProbe readinessProbe startupProbe restartPolicy terminationMessagePath terminationMessagePolicy stdin tty")
	secure := part(x, "securityContext")
	if secure["privileged"] == true {
		k.problem("%s: privileged is not possible on this firewall", at)
	}
	more, _ := part(secure, "capabilities")["add"].([]any)
	for _, c := range more {
		if !slices.Contains(usualRights, strings.TrimPrefix(strings.ToUpper(fmt.Sprint(c)), "CAP_")) {
			k.problem("%s: more capabilities, such as %v, are not possible on this firewall", at, c)
		}
	}
	if part(x, "lifecycle")["postStart"] != nil {
		k.problem("%s: lifecycle with postStart is not possible on this firewall", at)
	} else if part(x, "lifecycle")["preStop"] != nil {
		k.tell("The preStop of %s has no effect. The firewall asks it to stop in the usual way.", word(x, "name"))
	}
	k.only(at+": securityContext", secure, "privileged allowPrivilegeEscalation capabilities runAsUser runAsGroup runAsNonRoot readOnlyRootFilesystem seccompProfile")
	out := api.ContainerCompanion{Name: brief(word(x, "name")), Image: word(x, "image")}
	if out.Name == model.WaitName {
		out.Name += "-first"
	}
	for _, s := range []object{secure, pod} {
		if n, ok := number(s, "runAsUser"); ok && out.User == nil {
			out.User = &n
		}
		if n, ok := number(s, "runAsGroup"); ok && out.Group == nil {
			out.Group = &n
		}
	}
	// Kubernetes would not start it as root, so neither do we.
	strict, ok := secure["runAsNonRoot"]
	if !ok {
		strict = pod["runAsNonRoot"]
	}
	if strict == true && (out.User == nil || *out.User == 0) {
		k.problem("%s: runAsNonRoot is only possible with the number of a user in runAsUser", at)
	}
	if secure["readOnlyRootFilesystem"] == true {
		out.ReadOnly = model.Ptr(true)
	}
	if d := word(x, "workingDir"); d != "" {
		out.WorkingDirectory = &d
	}
	for _, p := range list(x, "ports") {
		if n, ok := number(p, "containerPort"); ok && word(p, "name") != "" {
			ports[word(p, "name")] = n
		}
		if p["hostPort"] != nil {
			k.problem("%s: hostPort is not possible on this firewall. Use a Service of the type LoadBalancer", at)
		}
	}
	if s := word(part(part(x, "resources"), "limits"), "memory"); s != "" {
		if mb, ok := megabytes(s); ok {
			out.MemoryMb = &mb
		} else {
			k.problem("%s: %q is no amount of memory", at, s)
		}
	}

	var env []api.ContainerSetting
	hidden := map[string]bool{} // variables with something from a Secret
	set := func(n, v string, secret bool) {
		hidden[n] = secret
		env = append(slices.DeleteFunc(env, func(e api.ContainerSetting) bool { return e.Name == n }), api.ContainerSetting{Name: n, Value: v})
	}
	fill := func(s string) (out string, secret bool) {
		out = variableRE.ReplaceAllStringFunc(s, func(m string) string {
			if m == "$$" {
				return "$"
			}
			for _, e := range env {
				if e.Name == m[2:len(m)-1] {
					secret = secret || hidden[e.Name]
					return e.Value
				}
			}
			return m
		})
		return out, secret
	}
	from := func(kind string, ref object, key string) map[string]string {
		v, ok := k.values[kind+" "+space(o)+"/"+word(ref, "name")]
		if _, found := v[key]; (!ok || key != "" && !found) && ref["optional"] != true {
			k.problem("%s: the file has no %s %s with what it needs", at, kind, strings.TrimSpace(word(ref, "name")+" "+key))
		}
		return v
	}
	for _, e := range list(x, "envFrom") {
		for kind, ref := range map[string]string{"ConfigMap": "configMapRef", "Secret": "secretRef"} {
			if e[ref] != nil {
				v := from(kind, part(e, ref), "")
				for _, n := range sorted(v) {
					set(word(e, "prefix")+n, v[n], kind == "Secret")
				}
			}
		}
	}
	for _, e := range list(x, "env") {
		n, ref := word(e, "name"), part(e, "valueFrom")
		switch {
		case ref == nil:
			v, secret := fill(word(e, "value"))
			set(n, v, secret)
		case ref["configMapKeyRef"] != nil || ref["secretKeyRef"] != nil:
			kind, r := "ConfigMap", part(ref, "configMapKeyRef")
			if r == nil {
				kind, r = "Secret", part(ref, "secretKeyRef")
			}
			if v, ok := from(kind, r, word(r, "key"))[word(r, "key")]; ok {
				set(n, v, kind == "Secret")
			}
		case word(part(ref, "fieldRef"), "fieldPath") == "metadata.name":
			set(n, name(o), false)
		case word(part(ref, "fieldRef"), "fieldPath") == "metadata.namespace":
			set(n, space(o), false)
		case word(part(ref, "fieldRef"), "fieldPath") == "spec.serviceAccountName":
			set(n, "default", false)
		case strings.HasPrefix(word(part(ref, "fieldRef"), "fieldPath"), "status.podIP"):
			set(n, ownAddress, false)
			k.tell("%s of %s has the address that it gets now. Change both when you change its address by hand.", n, name(o))
		case ref["resourceFieldRef"] != nil:
			if r := word(part(ref, "resourceFieldRef"), "resource"); r == "limits.memory" && out.MemoryMb != nil {
				set(n, strconv.Itoa(*out.MemoryMb<<20), false)
			} else {
				k.tell("%s of %s is left out, because there is no such limit here.", n, name(o))
			}
		default:
			k.problem("%s: the value of %s comes from something that does not exist here", at, n)
		}
	}
	if len(env) > 0 {
		out.Environment = &env
	}
	for key, to := range map[string]**[]string{"command": &out.Command, "args": &out.Arguments} {
		var parts []string
		l, _ := x[key].([]any)
		for _, a := range l {
			v, secret := fill(fmt.Sprint(a))
			if secret {
				// Everybody who may see the configuration can read arguments.
				k.problem("%s: the argument %s contains something from a Secret. That is only possible in environment variables and files", at, a)
			}
			parts = append(parts, v)
		}
		if parts != nil {
			*to = &parts
		}
	}

	var dirs []string
	var shared []api.ContainerShare
	var files []api.ContainerFile
	for _, v := range list(x, "volumeMounts") {
		n := word(v, "name")
		k.only(at+": volumeMounts", v, "name mountPath subPath subPathExpr readOnly recursiveReadOnly mountPropagation")
		what, ok := mounts.volumes[n]
		to, sub := path.Clean(word(v, "mountPath")), strings.Trim(word(v, "subPath"), "/")
		if s := word(v, "subPathExpr"); s != "" {
			sub, _ = fill(s)
			sub = strings.Trim(sub, "/")
		}
		switch {
		case !ok:
			k.problem("%s: there is no volume %s", at, n)
		case what == "": // told already
		case what == "files":
			found := false
			for _, f := range sorted(mounts.files[n]) {
				at, fits := path.Join(to, f), sub == ""
				if f == sub {
					at, fits = to, true
				} else if rest, ok := strings.CutPrefix(f, sub+"/"); ok && sub != "" {
					at, fits = path.Join(to, rest), true
				}
				if fits {
					files, found = append(files, api.ContainerFile{Path: at, Text: mounts.files[n][f]}), true
				}
			}
			if !found && sub != "" {
				k.problem("%s: the volume %s has no %s", at, n, sub)
			}
		case mounts.shared[n] != "":
			d := api.ContainerShare{Path: to, Name: mounts.shared[n]}
			if sub != "" {
				d.Directory = &sub
			}
			if v["readOnly"] == true {
				d.ReadOnly = model.Ptr(true)
			}
			shared = append(shared, d)
		default:
			dirs = append(dirs, to)
		}
	}
	if shared != nil {
		out.SharedDirectories = &shared
	}
	if files != nil {
		out.Files = &files
	}
	if dirs != nil {
		out.Volumes = &dirs
	}
	return out
}

// ownAddress stands for the address of the container in a variable, until it has one.
const ownAddress = "\x00address"

// usualRights are the capabilities that every container here has.
var usualRights = strings.Fields("CHOWN DAC_OVERRIDE FSETID FOWNER MKNOD SETGID SETUID SETFCAP SETPCAP NET_BIND_SERVICE SYS_CHROOT KILL AUDIT_WRITE")

func sorted(m map[string]string) []string {
	var out []string
	for n := range m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

var amountRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|k|M|G|T)?$`)

func megabytes(s string) (int, bool) {
	m := amountRE.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	n *= map[string]float64{"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40}[m[2]]
	mb := n / (1 << 20)
	if err != nil || mb > 1<<20 {
		return 0, false
	}
	return max(int(mb+0.999), 16), true
}

var serviceRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (k *kube) service(o object) {
	at, spec := title(o), part(o, "spec")
	k.only(at, spec, "type selector ports clusterIP clusterIPs loadBalancerIP loadBalancerClass sessionAffinity externalTrafficPolicy internalTrafficPolicy ipFamilies ipFamilyPolicy publishNotReadyAddresses allocateLoadBalancerNodePorts loadBalancerSourceRanges sessionAffinityConfig trafficDistribution healthCheckNodePort")
	if says(spec["loadBalancerSourceRanges"]) {
		k.tell("The loadBalancerSourceRanges of %s have no effect. The zones that you choose decide who reaches it.", name(o))
	}
	s := kubeService{from: k.from, space: space(o), name: name(o), selector: words(spec, "selector"), address: word(spec, "loadBalancerIP")}
	switch word(spec, "type") {
	case "", "ClusterIP":
	case "LoadBalancer":
		s.balanced = true
	case "NodePort":
		s.balanced = true
		k.tell("%s is of the type NodePort. The load balancer offers it at its own ports instead.", s.name)
	default:
		k.problem("%s: the type %s is not possible on this firewall. Use LoadBalancer", at, word(spec, "type"))
	}
	if !serviceRE.MatchString(s.name) {
		k.problem("%s: use up to 63 small letters, digits and dashes for the name", at)
	}
	if len(s.selector) == 0 {
		k.problem("%s does not say which pods it is for", at)
	}
	for _, p := range list(spec, "ports") {
		n, _ := number(p, "port")
		x := kubePort{name: word(p, "name"), port: n, protocol: strings.ToLower(word(p, "protocol"))}
		if x.protocol == "" {
			x.protocol = "tcp"
		}
		if x.target, _ = number(p, "targetPort"); x.target == 0 {
			if x.named = word(p, "targetPort"); x.named == "" {
				x.target = n
			}
		}
		if n < 1 || n > 65535 || x.protocol != "tcp" && x.protocol != "udp" {
			k.problem("%s: %s %d is not a port of TCP or UDP", at, x.protocol, n)
		}
		s.ports = append(s.ports, x)
	}
	k.services = append(k.services, s)
}

func (k *kube) route(o object) {
	at, spec := title(o), part(o, "spec")
	k.only(at, spec, "ingressClassName rules tls")
	x := kubeIngress{from: k.from, space: space(o), name: name(o), tls: map[string]string{}}
	if !serviceRE.MatchString(x.name) {
		k.problem("%s: use up to 63 small letters, digits and dashes for the name", at)
	}
	for n, v := range words(part(o, "metadata"), "annotations") {
		if strings.HasSuffix(n, "/backend-protocol") {
			x.encrypted = strings.EqualFold(v, "HTTPS")
			if !x.encrypted && !strings.EqualFold(v, "HTTP") {
				k.problem("%s: the backend protocol %s is not possible on this firewall", at, v)
			}
		} else if strings.Contains(n, "ingress") {
			k.tell("The annotation %s of %s has no effect here. The policy that was made has settings such as a sign-in.", n, name(o))
		}
	}
	for _, t := range list(spec, "tls") {
		l, _ := t["hosts"].([]any)
		for _, h := range l {
			x.tls[strings.ToLower(fmt.Sprint(h))] = word(t, "secretName")
		}
	}
	for _, r := range list(spec, "rules") {
		host := strings.ToLower(word(r, "host"))
		if host == "" {
			k.problem("%s: give each rule a host, such as wiki.example.com", at)
		}
		for _, p := range list(part(r, "http"), "paths") {
			s := part(part(p, "backend"), "service")
			if s == nil {
				k.problem("%s: only a service can answer for a path", at)
				continue
			}
			q := kubeRule{host: host, path: word(p, "path"), service: word(s, "name"), portName: word(part(s, "port"), "name")}
			q.port, _ = number(part(s, "port"), "number")
			switch kind := word(p, "pathType"); kind {
			case "Prefix":
			case "", "ImplementationSpecific":
				if q.path != "" && q.path != "/" {
					k.tell("The path %s of %s counts for everything below it as well.", q.path, x.name)
				}
			default:
				k.problem("%s: the pathType %s of %s is not possible on this firewall, only Prefix", at, kind, q.path)
			}
			if q.path = strings.TrimRight(q.path, "/"); slices.ContainsFunc(x.rules, func(y kubeRule) bool { return y.host == q.host && y.path == q.path }) {
				k.problem("%s: %s%s is there twice", at, host, q.path)
				continue
			}
			x.rules = append(x.rules, q)
		}
	}
	if len(x.rules) == 0 {
		k.problem("%s has no rules", at)
	}
	// The policies go from top to bottom, and the longest path counts first.
	slices.SortStableFunc(x.rules, func(a, b kubeRule) int { return len(b.path) - len(a.path) })
	k.ingress = append(k.ingress, x)
}

// Offered is what Apply did with a file.
type Offered struct {
	Name                       string // for Docker Compose and Helm
	Containers, Offered, Notes []string
}

// Chart is what a Helm chart became: a file for Kubernetes.
type Chart struct {
	Name, Version string
	Again         string // the file of a second time, if the chart makes up passwords
}

// passwords puts back what the chart made up when it was used first, because the data of
// its programs still has that. What differs between two times is made up.
func (k *kube) passwords(c *model.Config, again string) {
	if again == "" {
		return
	}
	k2 := newKube(again)
	k2.from, k2.project = k.from, k.project
	k2.read()
	for n, p := range k.pods {
		i := slices.IndexFunc(model.Containers(*c), func(x api.Container) bool { return x.Name == p.container.Name && ownerOf(x.Description) == p.owner() })
		j := slices.IndexFunc(k2.pods, func(y kubePod) bool { return y.container.Name == p.container.Name })
		if i < 0 || j < 0 {
			continue
		}
		had, other, x := model.Containers(*c)[i], k2.pods[j].container, &k.pods[n].container
		keepSettings(x.Environment, other.Environment, had.Environment)
		keepFiles(x.Files, other.Files, had.Files)
		for m := range model.List(x.Companions) {
			y := &(*x.Companions)[m]
			same := func(z api.ContainerCompanion) bool { return z.Name == y.Name }
			i, j := slices.IndexFunc(model.Companions(had), same), slices.IndexFunc(model.Companions(other), same)
			if i < 0 || j < 0 {
				continue
			}
			keepSettings(y.Environment, model.Companions(other)[j].Environment, model.Companions(had)[i].Environment)
			keepFiles(y.Files, model.Companions(other)[j].Files, model.Companions(had)[i].Files)
		}
	}
}

func keepSettings(now, again, had *[]api.ContainerSetting) {
	for i, x := range model.List(now) {
		same := func(y api.ContainerSetting) bool { return y.Name == x.Name }
		a, h := slices.IndexFunc(model.List(again), same), slices.IndexFunc(model.List(had), same)
		if a >= 0 && h >= 0 && (*again)[a].Value != x.Value {
			(*now)[i].Value = (*had)[h].Value
		}
	}
}

func keepFiles(now, again, had *[]api.ContainerFile) {
	for i, x := range model.List(now) {
		same := func(y api.ContainerFile) bool { return y.Path == x.Path }
		a, h := slices.IndexFunc(model.List(again), same), slices.IndexFunc(model.List(had), same)
		if a >= 0 && h >= 0 && (*again)[a].Text != x.Text {
			(*now)[i].Text = (*had)[h].Text
		}
	}
}

func newKube(text string) *kube {
	return &kube{text: text, from: fromFile, values: map[string]map[string]string{}, claims: map[string]string{}, at: map[string]bool{}}
}

// Apply puts what the file in r describes into c, or takes it out. For a Helm chart, that
// is the file that the chart made.
func Apply(c *model.Config, r api.KubernetesFile, chart *Chart, s Surroundings) (Offered, error) {
	k := newKube(model.Str(r.Text))
	out := Offered{}
	switch {
	case chart != nil:
		k.from, k.project, k.more = fromChart, model.Str(r.Name), chart.Name+" "+chart.Version
		if !projectRE.MatchString(k.project) {
			return out, errBadName
		}
		k.read()
	case compose.Is(k.text):
		k.from = fromCompose
		k.compose(r)
	default:
		k.read()
	}
	out.Name = k.project
	for _, p := range k.pods {
		out.Containers = append(out.Containers, p.container.Name)
	}
	if model.Bool(r.Remove) {
		// A file that is refused today can have been fine before, so only its names count.
		if len(k.pods)+len(k.services)+len(k.ingress) == 0 {
			return out, k.err()
		}
		k.takeAway(c)
		out.Notes = []string{"The data of its containers stays until you delete it."}
		return out, nil
	}
	if err := k.err(); err != nil {
		return out, err
	}
	iface := model.Str(r.Interface)
	if iface == "" {
		iface = network(c, s)
	} else if i, ok := model.FindInterface(model.Effective(*c), iface); !ok || !joins(i, false) {
		return out, fmt.Errorf("%s is not a bridge with a fixed address", iface)
	}
	k.orphans(c)
	if chart != nil {
		k.passwords(c, chart.Again)
	}
	k.containers(c, iface)
	if err := k.err(); err != nil {
		return out, err
	}
	if err := Assign(c, s); err != nil {
		return out, err
	}
	if k.from == fromCompose {
		k.hosts(c)
	} else {
		k.names(c)
	}
	k.addresses(c)
	from := model.List(r.From)
	for _, z := range from {
		if !slices.ContainsFunc(c.Zones, func(x api.Zone) bool { return x.Name == z }) {
			k.problem("There is no zone %q", z)
		}
	}
	if len(from) == 0 && (len(k.ingress) > 0 || slices.ContainsFunc(k.services, func(x kubeService) bool { return x.balanced })) {
		k.problem("Choose the zones whose devices may use what this file offers")
	}
	if err := k.err(); err != nil {
		return out, err
	}
	m := &maker{kube: k, c: c, s: s, iface: iface, zone: zoneOf(*c, iface), from: from, atFirewall: model.Bool(r.FirewallAddress), internet: outside(*c), made: map[string]bool{}}
	for _, x := range k.services {
		if x.balanced {
			m.balance(x)
		}
	}
	for _, x := range k.ingress {
		m.publish(x, model.Str(r.Certificate))
	}
	// What an earlier version of the file made and this one does not.
	m.drop(c, m.made)
	m.leftover()
	for a := range k.gone {
		attempt(c, func(x *model.Config) { forget(x, a) })
	}
	if len(k.pods) > 0 && len(m.offered) == 0 && k.project != "" && !slices.ContainsFunc(from, func(z string) bool { return m.internet[z] }) {
		if k.from == fromChart {
			k.tell("Nothing in it is offered to other devices. Many charts do so with the value service.type: LoadBalancer.")
		} else {
			k.tell("Nothing in it is offered to other devices, because the file has no ports.")
		}
	}
	out.Offered, out.Notes = m.offered, k.notes
	return out, k.err()
}

func (k *kube) err() error {
	if len(k.problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(k.problems, ".\n"))
}

// containers adds those of the file, or changes the ones it made before.
func (k *kube) containers(c *model.Config, iface string) {
	l := slices.Clone(model.Containers(*c))
	for _, p := range k.pods {
		x := p.container
		x.Interface = iface
		i := slices.IndexFunc(l, func(y api.Container) bool { return y.Name == x.Name })
		if i < 0 {
			l = append(l, x)
			continue
		}
		if ownerOf(l[i].Description) != p.owner() {
			k.problem("There is already a container %s, which was not made for the %s", x.Name, strings.TrimPrefix(p.owner(), k.from))
			continue
		}
		k.at[l[i].Address] = true
		x.Uuid, x.HostPart, x.WaitFor = l[i].Uuid, l[i].HostPart, l[i].WaitFor
		if l[i].Interface == iface {
			x.Address = l[i].Address
		} else if l[i].Address == x.Name {
			forget(c, x.Name)
		}
		for _, d := range model.List(x.SharedDirectories) {
			if slices.Contains(model.List(l[i].Volumes), d.Path) {
				k.tell("%s of %s is now shared and empty. Its earlier data stays in the directory of the container on the firewall.", d.Path, x.Name)
			}
		}
		for n, y := range model.Companions(x) {
			for _, was := range model.Companions(l[i]) {
				if was.Name == y.Name {
					(*x.Companions)[n].Uuid = was.Uuid
				}
			}
		}
		l[i] = x
	}
	c.Containers = &l
}

// orphans takes out the containers that an earlier version of a project had.
func (k *kube) orphans(c *model.Config) {
	k.gone = map[string]bool{}
	if k.project == "" {
		return
	}
	l := slices.DeleteFunc(slices.Clone(model.Containers(*c)), func(x api.Container) bool {
		owner := ownerOf(x.Description)
		from, _, space, _ := objectOf(owner)
		if from != k.from || space != k.project || slices.ContainsFunc(k.pods, func(p kubePod) bool { return p.owner() == owner }) {
			return false
		}
		k.at[x.Address], k.gone[x.Address] = true, true
		k.tell("The container %s goes, because it is no longer there. Its data stays until you delete it.", x.Name)
		return true
	})
	if c.Containers = &l; len(l) == 0 {
		c.Containers = nil
	}
}

// addresses fills in those that were not known before.
func (k *kube) addresses(c *model.Config) {
	e := model.Effective(*c)
	for _, p := range k.pods {
		for _, x := range model.Containers(*c) {
			if x.Name != p.container.Name {
				continue
			}
			programs := []*[]api.ContainerSetting{x.Environment}
			for _, y := range model.Companions(x) {
				programs = append(programs, y.Environment)
			}
			for _, l := range programs {
				for n := range model.List(l) {
					if (*l)[n].Value == ownAddress {
						(*l)[n].Value = addressOf(e, x.Name)
					}
				}
			}
		}
	}
}

// behind lists the pods of a service.
func (k *kube) behind(s kubeService) []kubePod {
	var out []kubePod
	for _, p := range k.pods {
		fits := p.space == s.space
		for n, v := range s.selector {
			is, ok := p.labels[n]
			fits = fits && ok && is == v
		}
		if fits {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		k.problem("Service %s: no program in this file has its labels", s.name)
	}
	return out
}

func (k *kube) port(s kubeService, p kubePort, pod kubePod) int {
	if p.target != 0 {
		return p.target
	}
	if n, ok := pod.ports[p.named]; ok {
		return n
	}
	k.problem("Service %s: %s has no port called %s", s.name, pod.container.Name, p.named)
	return 0
}

// long is the whole name of a service inside a cluster.
func (s kubeService) long() []string {
	return []string{s.name + "." + s.space + ".svc.cluster.local", s.name + "." + s.space + ".svc", s.name + "." + s.space}
}

// names lets the programs find each other by the names of the services.
func (k *kube) names(c *model.Config) {
	hosts := slices.Clone(model.List(c.Dns.Hosts))
	for _, p := range k.pods {
		k.at[addressOf(*c, p.container.Name)] = true
	}
	for _, s := range k.services {
		pods := k.behind(s)
		if len(pods) == 0 {
			continue
		}
		to := addressOf(*c, pods[0].container.Name)
		if len(pods) > 1 {
			k.tell("The name %s leads to %s only, not to every program behind the service.", s.name, pods[0].container.Name)
		}
		for _, p := range s.ports {
			if n := k.port(s, p, pods[0]); n != p.port && n != 0 {
				k.tell("Containers reach %s at port %d of the program itself, not at %d.", s.name, n, p.port)
			}
		}
		names := []string{}
		// What the address plan notes is a name already.
		if to != s.name {
			names = append(names, s.name)
		} else {
			hosts = slices.DeleteFunc(hosts, func(h api.DnsHost) bool { return strings.EqualFold(h.Name, s.name) && k.at[h.Address] })
		}
		for _, n := range s.long() {
			if strings.Contains(k.text, n) {
				names = append(names, n)
			}
		}
		for _, n := range names {
			i := slices.IndexFunc(hosts, func(h api.DnsHost) bool { return strings.EqualFold(h.Name, n) })
			if i < 0 {
				hosts = append(hosts, api.DnsHost{Name: n, Address: to})
			} else if k.at[hosts[i].Address] {
				hosts[i].Address = to
			} else {
				k.problem("The name %s leads to %s already", n, hosts[i].Address)
			}
		}
	}
	if len(hosts) > 0 {
		c.Dns.Hosts = &hosts
	}
}

// maker adds what the file offers to zones.
type maker struct {
	*kube
	c     *model.Config
	s     Surroundings
	iface string
	zone  string
	from  []string
	// atFirewall offers services at the addresses that the firewall has.
	atFirewall bool
	internet   map[string]bool
	made       map[string]bool // what the file needs, as the list and the name
	offered    []string
}

const balancedSuffix = "-lb"

// address gives the firewall one more address, called object. The one from before stays.
func (m *maker) address(object, want, owner string) string {
	about := owner + ", where it answers"
	m.made["addresses "+object] = true
	e := model.Effective(*m.c)
	if named(*m.c, object) {
		if addressOwner(*m.c, object) != owner {
			m.problem("There is already an address object %s", object)
			return ""
		}
		for _, x := range e.Addresses {
			v := model.List(x.Values)
			if x.Name != object || len(v) != 1 || want != "" && v[0] != want {
				continue
			}
			if slices.ContainsFunc(e.Interfaces, func(i api.Interface) bool { return slices.Contains(model.List(i.Addresses), v[0]+"/32") }) {
				return v[0]
			}
		}
		// Another one is wanted, or somebody took it from the firewall.
		takeAddress(m.c, object)
		e = model.Effective(*m.c)
	}
	iface := m.iface
	if want != "" {
		w, err := netip.ParseAddr(want)
		i := slices.IndexFunc(e.Interfaces, func(i api.Interface) bool {
			return err == nil && slices.ContainsFunc(networks(i), func(p netip.Prefix) bool { return p.Contains(w) })
		})
		if i < 0 {
			m.problem("%s is in no network of this firewall", want)
			return ""
		}
		iface = e.Interfaces[i].Name
	}
	i, _ := model.FindInterface(e, iface)
	if err := mayGive(e, i, m.s); err != nil {
		m.problem("%s", err)
		return ""
	}
	a, err := spare(e, i, want, m.s)
	if err != nil {
		m.problem("%s", err)
		return ""
	}
	if note(m.c, object, about, iface, a) != object {
		m.c.Addresses = append(slices.Clone(m.c.Addresses), api.Address{Name: object, Type: api.AddressTypeStatic, Description: &about, Values: &[]string{a.String()}})
	}
	answer(m.c, iface, a)
	return a.String()
}

// policy adds p, or brings the one from before up to date. What somebody added to
// that one stays.
func (m *maker) policy(p api.Policy) {
	p.Action, p.To = api.PolicyActionAllow, m.zone
	// Its name can be another one by now, or that of something else.
	same := func(x api.Policy) bool { return x.From == p.From && model.Str(x.Description) == *p.Description }
	i := slices.IndexFunc(m.c.Policies, same)
	if i >= 0 {
		p.Name = m.c.Policies[i].Name
	} else {
		i = slices.IndexFunc(m.c.Policies, func(x api.Policy) bool { return x.Name == p.Name })
	}
	m.made["policies "+p.Name] = true
	switch {
	case i < 0:
		m.c.Policies = insert(*m.c, p)
	case !same(m.c.Policies[i]):
		m.problem("There is already a policy %s", p.Name)
	default:
		m.c.Policies = slices.Clone(m.c.Policies)
		x := &m.c.Policies[i]
		x.From, x.To, x.Services, x.Destinations, x.SendTo = p.From, p.To, p.Services, p.Destinations, p.SendTo
	}
}

// pool makes the server pool for a port of a service. The load balancer and the proxy
// each have their own, because they talk to the servers in different ways.
func (m *maker) pool(s kubeService, p kubePort, web, encrypted bool) string {
	name := fmt.Sprintf("%s-%d", s.name, p.port)
	if encrypted {
		name += "-tls"
	} else if web {
		name += webSuffix
	}
	name = brief(name)
	owner := s.owner()
	x := api.ServerPool{Name: name, Description: &owner, Servers: []api.PublishedServer{}}
	pods := m.behind(s)
	if web {
		if x.HealthPath = m.check(s, p, pods, encrypted); x.HealthPath != nil {
			x.Description = model.Ptr(owner + checkedAt + *x.HealthPath)
		}
	}
	for _, pod := range pods {
		x.Servers = append(x.Servers, api.PublishedServer{Name: pod.container.Name, Address: addressOf(*m.c, pod.container.Name), Port: m.port(s, p, pod)})
	}
	if encrypted {
		x.ServerTls = model.Ptr(api.ServerPoolServerTlsNoVerify)
	}
	l := slices.Clone(model.List(m.c.ServerPools))
	i := slices.IndexFunc(l, func(y api.ServerPool) bool { return y.Name == name })
	switch {
	case i < 0:
		l = append(l, x)
	case ownerOf(l[i].Description) != owner:
		m.problem("There is already a load balancer %s", name)
	default:
		l[i].Servers, l[i].ServerTls = x.Servers, x.ServerTls
		// A page that somebody chose by hand stays.
		if h := model.Str(l[i].HealthPath); h == "" || model.Str(l[i].Description) == owner+checkedAt+h {
			l[i].HealthPath, l[i].Description = x.HealthPath, x.Description
		}
	}
	m.c.ServerPools, m.made["serverPools "+name] = &l, true
	return name
}

const checkedAt = ", checked at "

var pageRE = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)

// check finds the page that tells whether a server works, if all pods have the same.
func (m *maker) check(s kubeService, p kubePort, pods []kubePod, encrypted bool) *string {
	for _, pod := range pods {
		r := pod.ready
		if r == nil || r.encrypted != encrypted || !pageRE.MatchString(r.path) || r.path != pods[0].ready.path {
			return nil
		}
		at := r.port.target
		if at == 0 {
			at = pod.ports[r.port.named]
		}
		if at != m.port(s, p, pod) {
			return nil
		}
	}
	if len(pods) == 0 {
		return nil
	}
	for _, pod := range pods {
		pod.ready.used = true
	}
	return &pods[0].ready.path
}

// balance lets the load balancer answer for a service.
func (m *maker) balance(s kubeService) {
	object, at := brief(s.name+balancedSuffix), ""
	own := func(z string) bool { return s.address != "" || !m.internet[z] && !m.atFirewall }
	if slices.ContainsFunc(m.from, own) {
		if at = m.address(object, s.address, s.owner()); at == "" {
			return
		}
	}
	for _, p := range s.ports {
		service, owner := brief(fmt.Sprintf("%s-%s-%d", s.name, p.protocol, p.port)), s.owner()
		i := slices.IndexFunc(m.c.Services, func(x api.Service) bool { return x.Name == service })
		if i < 0 {
			m.c.Services = append(slices.Clone(m.c.Services), api.Service{Name: service, Description: &owner, Protocol: api.ServiceProtocol(p.protocol), Ports: &[]string{strconv.Itoa(p.port)}})
		} else if ownerOf(m.c.Services[i].Description) != owner {
			m.problem("There is already a service %s", service)
		}
		m.made["services "+service] = true
		to := api.SendTo{}
		if p.protocol == "udp" || (m.atFirewall && s.address == "" || s.from == fromCompose) && len(m.behind(s)) == 1 {
			// The proxy knows only TCP, so the rules forward this. At the address of the firewall,
			// and for Docker Compose, they do it for a single program too, which then sees who asks.
			pods := m.behind(s)
			if len(pods) != 1 {
				m.problem("Service %s: UDP can go to one program only", s.name)
				continue
			}
			to.Address, to.Port = model.Ptr(addressOf(*m.c, pods[0].container.Name)), model.Ptr(strconv.Itoa(m.port(s, p, pods[0])))
		} else {
			to.Pool, to.Mode = model.Ptr(m.pool(s, p, false, false)), model.Ptr(api.SendToModeTcp)
		}
		for _, z := range m.from {
			x := api.Policy{Name: brief(fmt.Sprintf("%s-to-%s", z, service)), Description: mark(s.from, "Service", s.space, s.name, fmt.Sprintf("%s %d", p.protocol, p.port)), From: z, Services: &[]string{service}, SendTo: model.Ptr(to)}
			if own(z) {
				x.Destinations = &[]string{object}
			} else if !slices.ContainsFunc(m.c.Policies, func(y api.Policy) bool { return y.From == z && model.Str(y.Description) == *x.Description }) {
				if by := model.Occupied(model.Effective(*m.c), z, netip.Addr{}, p.protocol, p.port); by != "" {
					more := ""
					if m.atFirewall {
						more = ". Give what it offers an address of its own, or use another port"
					}
					m.problem("Service %s: port %d is already used by %s in the zone %s%s", s.name, p.port, by, z, more)
				}
			}
			m.policy(x)
		}
		if at != "" {
			m.offered = append(m.offered, fmt.Sprintf("%s:%d (%s)", at, p.port, p.protocol))
		} else if a := m.firewall(); a.IsValid() {
			m.offered = append(m.offered, fmt.Sprintf("%s:%d (%s)", a, p.port, p.protocol))
		}
	}
	if slices.ContainsFunc(m.from, func(z string) bool { return !own(z) && m.internet[z] }) {
		m.tell("From the internet, %s answers at the internet address of this firewall.", s.name)
	}
}

// firewall is an address of the firewall in one of the zones inside.
func (m *maker) firewall() netip.Addr {
	e := model.Effective(*m.c)
	for _, z := range m.from {
		for _, n := range zoneInterfaces(*m.c, z) {
			if i, ok := model.FindInterface(e, n); ok && !m.internet[z] {
				if a := own(i, m.s.Own); a.IsValid() {
					return a
				}
			}
		}
	}
	return netip.Addr{}
}

// certificate finds the one for host.
func (m *maker) certificate(host, want, secret string) string {
	l := model.List(m.c.Certificates)
	for _, n := range []string{want, secret} {
		if n != "" && slices.ContainsFunc(l, func(x api.Certificate) bool { return x.Name == n }) {
			return n
		}
	}
	_, domain, _ := strings.Cut(host, ".")
	for _, x := range l {
		for _, d := range x.Domains {
			if strings.EqualFold(d, host) || strings.EqualFold(d, "*."+domain) {
				return x.Name
			}
		}
	}
	return ""
}

// publish lets the reverse proxy answer for an Ingress.
func (m *maker) publish(x kubeIngress, want string) {
	object := brief(x.name + webSuffix)
	inside := slices.ContainsFunc(m.from, func(z string) bool { return !m.internet[z] })
	if inside && m.address(object, "", x.owner()) == "" {
		return
	}
	if want != "" && m.certificate("", want, "") != want {
		m.problem("There is no certificate %q", want)
		return
	}
	for _, q := range x.rules {
		i := slices.IndexFunc(m.services, func(s kubeService) bool { return s.space == x.space && s.name == q.service })
		if i < 0 {
			m.problem("Ingress %s: the file has no service %s", x.name, q.service)
			continue
		}
		s := m.services[i]
		j := slices.IndexFunc(s.ports, func(p kubePort) bool {
			return p.protocol == "tcp" && (q.port != 0 && p.port == q.port || q.portName != "" && p.name == q.portName)
		})
		if j < 0 {
			m.problem("Ingress %s: the service %s has no such port", x.name, s.name)
			continue
		}
		secret, secure := x.tls[q.host]
		to := api.SendTo{Pool: model.Ptr(m.pool(s, s.ports[j], true, x.encrypted)), HostNames: &[]string{q.host}, Mode: model.Ptr(api.SendToModeHttp)}
		service := "http"
		if secure || want != "" {
			cert := m.certificate(q.host, want, secret)
			if cert == "" {
				m.problem("Ingress %s asks for encryption. Add a certificate for %s first, or choose one", x.name, q.host)
				continue
			}
			service, to.Mode, to.Certificate, to.RedirectHttp = "https", model.Ptr(api.SendToModeHttps), &cert, model.Ptr(true)
		}
		if q.path != "" {
			to.Path = &q.path
		}
		for _, z := range m.from {
			p := api.Policy{Name: m.spare(z, x), Description: mark(x.from, "Ingress", x.space, x.name, q.host+q.path), From: z, Services: &[]string{service}, SendTo: model.Ptr(to)}
			if !m.internet[z] {
				p.Destinations = &[]string{object}
			}
			m.policy(p)
		}
		if at := service + "://" + q.host + q.path; !slices.Contains(m.offered, at) {
			m.offered = append(m.offered, at)
		}
		if !inside || strings.Contains(q.host, "*") {
			continue
		}
		hosts := model.List(m.c.Dns.Hosts)
		if i := slices.IndexFunc(hosts, func(h api.DnsHost) bool { return strings.EqualFold(h.Name, q.host) }); i < 0 {
			m.c.Dns.Hosts = model.Ptr(append(slices.Clone(hosts), api.DnsHost{Name: q.host, Address: object}))
		} else if hosts[i].Address != object {
			m.problem("Ingress %s: the name %s leads to %s already. Remove it from the DNS names first", x.name, q.host, hosts[i].Address)
		}
	}
	m.order(x)
	if slices.ContainsFunc(m.from, func(z string) bool { return m.internet[z] }) {
		m.tell("For the internet, let the names of %s lead to the internet address of this firewall at your DNS provider.", x.name)
	}
}

// spare returns a name for one more policy of x.
func (m *maker) spare(zone string, x kubeIngress) string {
	for n := 1; ; n++ {
		name := brief(fmt.Sprintf("%s-to-%s%s-%d", zone, x.name, webSuffix, n))
		if !slices.ContainsFunc(m.c.Policies, func(p api.Policy) bool { return p.Name == name }) {
			return name
		}
	}
}

// order puts the policies of x in the order of its rules, in the places that they have.
func (m *maker) order(x kubeIngress) {
	rank := map[string]int{}
	for n, q := range x.rules {
		rank[*mark(x.from, "Ingress", x.space, x.name, q.host+q.path)] = n
	}
	for _, z := range m.from {
		var at []int
		var l []api.Policy
		for i, p := range m.c.Policies {
			if _, ok := rank[model.Str(p.Description)]; ok && p.From == z {
				at, l = append(at, i), append(l, p)
			}
		}
		slices.SortStableFunc(l, func(a, b api.Policy) int { return rank[*a.Description] - rank[*b.Description] })
		for n, i := range at {
			m.c.Policies[i] = l[n]
		}
	}
}

// leftover tells what is not in the file, but can have been in an earlier version.
func (m *maker) leftover() {
	for _, p := range m.pods {
		if p.ready != nil && !p.ready.used {
			m.tell("The readinessProbe of %s has no effect. The load balancer and the proxy look whether its port answers.", p.container.Name)
		}
	}
	for _, x := range model.Containers(*m.c) {
		owner := ownerOf(x.Description)
		if m.project != "" || slices.ContainsFunc(m.pods, func(p kubePod) bool { return p.owner() == owner }) {
			continue
		}
		if slices.ContainsFunc(m.pods, func(p kubePod) bool { return strings.HasPrefix(owner, fromFile+"pod "+p.space+"/") }) {
			m.tell("The container %s came from a Kubernetes file too, but is not in this one. Delete it if you no longer need it.", x.Name)
		}
	}
}

// drop removes what was made for the services and ingresses of the file, and for
// those that are no longer in it but lead to its containers. What is in keep stays.
func (k *kube) drop(c *model.Config, keep map[string]bool) {
	owners := map[string]bool{"": false}
	for _, x := range k.services {
		owners[x.owner()] = true
	}
	for _, x := range k.ingress {
		owners[x.owner()] = true
	}
	pools := map[string]bool{} // that lead to the containers
	for _, x := range model.List(c.ServerPools) {
		if slices.ContainsFunc(x.Servers, func(s api.PublishedServer) bool { return k.at[s.Address] }) {
			pools[x.Name] = true
			if o := ownerOf(x.Description); o != "" {
				owners[o] = true
			}
		}
	}
	for _, x := range c.Policies {
		if o := ownerOf(x.Description); o != "" && x.SendTo != nil && (pools[model.Str(x.SendTo.Pool)] || k.at[model.Str(x.SendTo.Address)]) {
			owners[o] = true
		}
	}
	gone := func(list, name string, description *string) bool {
		return owners[ownerOf(description)] && !keep[list+" "+name]
	}
	published := map[string]bool{} // host and address object of what goes and what stays
	c.Policies = slices.DeleteFunc(slices.Clone(c.Policies), func(x api.Policy) bool {
		out := gone("policies", x.Name, x.Description)
		if x.SendTo != nil && len(model.List(x.Destinations)) == 1 {
			for _, h := range model.List(x.SendTo.HostNames) {
				key := strings.ToLower(h) + " " + (*x.Destinations)[0]
				if was, ok := published[key]; !ok || was {
					published[key] = out
				}
			}
		}
		return out
	})
	hosts := slices.DeleteFunc(slices.Clone(model.List(c.Dns.Hosts)), func(h api.DnsHost) bool { return published[strings.ToLower(h.Name)+" "+h.Address] })
	if c.Dns.Hosts = &hosts; len(hosts) == 0 {
		c.Dns.Hosts = nil
	}
	l := slices.Clone(model.List(c.ServerPools))
	for _, x := range l {
		if gone("serverPools", x.Name, x.Description) {
			attempt(c, func(n *model.Config) {
				left := slices.DeleteFunc(slices.Clone(model.List(n.ServerPools)), func(y api.ServerPool) bool { return y.Name == x.Name })
				if n.ServerPools = &left; len(left) == 0 {
					n.ServerPools = nil
				}
			})
		}
	}
	for _, x := range slices.Clone(c.Services) {
		if gone("services", x.Name, x.Description) {
			attempt(c, func(n *model.Config) {
				n.Services = slices.DeleteFunc(slices.Clone(n.Services), func(y api.Service) bool { return y.Name == x.Name })
			})
		}
	}
	var objects []string
	for _, x := range c.Addresses {
		objects = append(objects, x.Name)
	}
	for _, x := range model.List(c.Allocations) {
		objects = append(objects, x.Name)
	}
	for _, o := range objects {
		if owners[addressOwner(*c, o)] && !keep["addresses "+o] {
			attempt(c, func(n *model.Config) { takeAddress(n, o) })
		}
	}
}

// addressOwner returns what the address object called name was made for.
func addressOwner(c model.Config, name string) string {
	for _, x := range c.Addresses {
		if x.Name == name {
			return ownerOf(x.Description)
		}
	}
	for _, x := range model.List(c.Allocations) {
		if x.Name == name {
			return ownerOf(x.Description)
		}
	}
	return ""
}

// takeAway removes all that the file made.
func (k *kube) takeAway(c *model.Config) {
	l := slices.Clone(model.Containers(*c))
	for _, p := range k.pods {
		if i := slices.IndexFunc(l, func(x api.Container) bool { return ownerOf(x.Description) == p.owner() }); i >= 0 {
			k.at[l[i].Address] = true
			l = slices.Delete(l, i, i+1)
		}
	}
	c.Containers = &l
	known := map[string]bool{}
	for _, s := range k.services {
		known[s.name] = true
		for _, n := range s.long() {
			known[n] = true
		}
	}
	hosts := slices.DeleteFunc(slices.Clone(model.List(c.Dns.Hosts)), func(h api.DnsHost) bool { return k.at[h.Address] && (k.all || known[strings.ToLower(h.Name)]) })
	if c.Dns.Hosts = &hosts; len(hosts) == 0 {
		c.Dns.Hosts = nil
	}
	k.drop(c, nil)
	for n := range k.at {
		attempt(c, func(x *model.Config) { forget(x, n) })
	}
}
