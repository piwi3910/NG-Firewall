package catalog

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// Kubernetes files become ordinary settings of the firewall, not objects in its
// Kubernetes: so the commit, its undo, the policies and the address plan cover them,
// and nothing in a file can give a container more rights than one made by hand. What
// has no counterpart is refused, because a program that silently lacks a part of its
// description fails in ways that nobody can explain.

// fromFile marks what a Kubernetes file made, which the same file may change again.
const fromFile = "From a Kubernetes file"

type object = map[string]any

type kube struct {
	text     string
	problems []string
	notes    []string
	values   map[string]map[string]string // of ConfigMap and Secret, by kind, namespace and name
	pods     []kubePod
	services []kubeService
	ingress  []kubeIngress
	claims   map[string]string // who uses a PersistentVolumeClaim
}

type kubePod struct {
	space     string
	labels    map[string]string
	ports     map[string]int
	container api.Container
}

type kubePort struct {
	name     string
	protocol string
	port     int
	target   int // 0 when it is called targetName
	named    string
}

type kubeService struct {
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
		if v != nil && !slices.Contains(words, n) {
			more = append(more, n)
		}
	}
	slices.Sort(more)
	for _, n := range more {
		k.problem("%s: %s is not possible on this firewall", at, n)
	}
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
	k.only(at, spec, "containers initContainers volumes securityContext restartPolicy terminationGracePeriodSeconds dnsPolicy serviceAccountName serviceAccount automountServiceAccountToken enableServiceLinks nodeSelector affinity tolerations topologySpreadConstraints priorityClassName hostname")
	if s := word(spec, "serviceAccountName"); s != "" && s != "default" {
		k.tell("%s gets no access to Kubernetes itself, so its service account %s has no effect.", name(o), s)
	}
	secure := part(spec, "securityContext")
	k.only(at+": securityContext", secure, "runAsUser runAsGroup runAsNonRoot fsGroup fsGroupChangePolicy seccompProfile supplementalGroups")
	p := kubePod{space: space(o), labels: words(meta, "labels"), ports: map[string]int{}}
	volumes := map[string]string{} // what each one is, for somebody who uses it
	for _, v := range claims {
		volumes[name(v)] = "own"
	}
	for _, v := range list(spec, "volumes") {
		n := word(v, "name")
		switch {
		case v["persistentVolumeClaim"] != nil:
			volumes[n] = "claim " + space(o) + "/" + word(part(v, "persistentVolumeClaim"), "claimName")
		case v["emptyDir"] != nil:
			volumes[n] = "own"
		default:
			for kind := range v {
				if kind != "name" {
					k.problem("%s: the volume %s is a %s. Only directories for data are possible, and settings in environment variables", at, n, kind)
				}
			}
			volumes[n] = ""
		}
	}
	used := map[string]string{} // volume and path in it to the container
	var all []api.ContainerCompanion
	main := 0
	inits := list(spec, "initContainers")
	for n, x := range append(slices.Clone(inits), list(spec, "containers")...) {
		if n < len(inits) && word(x, "restartPolicy") != "Always" {
			k.problem("%s: %s runs once before the others, which is not possible on this firewall", at, word(x, "name"))
			continue
		}
		if n >= len(inits) && (len(all) == len(inits) || word(x, "name") == name(o)) {
			main = len(all)
		}
		all = append(all, k.program(o, x, secure, volumes, used, p.ports))
	}
	if main >= len(all) {
		k.problem("%s has no containers", at)
		return
	}
	m := all[main]
	all = slices.Delete(all, main, main+1)
	p.container = api.Container{Name: name(o), Description: model.Ptr(fromFile), Image: m.Image, User: m.User, Environment: m.Environment, Volumes: m.Volumes, Arguments: m.Arguments, MemoryMb: m.MemoryMb, Address: Auto}
	if len(all) > 0 {
		p.container.Companions = &all
	}
	if slices.ContainsFunc(k.pods, func(x kubePod) bool { return x.container.Name == p.container.Name }) {
		k.problem("%s: two programs in this file have this name", at)
	}
	k.pods = append(k.pods, p)
}

var variableRE = regexp.MustCompile(`\$\$|\$\(([A-Za-z_][A-Za-z0-9_.-]*)\)`)

// program reads one container of o.
func (k *kube) program(o, x, pod object, volumes, used map[string]string, ports map[string]int) api.ContainerCompanion {
	at := title(o)
	if n := word(x, "name"); n != name(o) {
		at += ", container " + n
	}
	k.only(at, x, "name image imagePullPolicy args env envFrom ports resources volumeMounts securityContext livenessProbe readinessProbe startupProbe restartPolicy terminationMessagePath terminationMessagePolicy stdin tty")
	secure := part(x, "securityContext")
	if secure["privileged"] == true {
		k.problem("%s: privileged is not possible on this firewall", at)
	}
	if part(secure, "capabilities")["add"] != nil {
		k.problem("%s: more capabilities are not possible on this firewall", at)
	}
	k.only(at+": securityContext", secure, "privileged allowPrivilegeEscalation capabilities runAsUser runAsGroup runAsNonRoot readOnlyRootFilesystem seccompProfile")
	out := api.ContainerCompanion{Name: word(x, "name"), Image: word(x, "image")}
	for _, s := range []object{secure, pod} {
		if n, ok := number(s, "runAsUser"); ok && out.User == nil {
			out.User = &n
		}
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
	set := func(n, v string) {
		env = append(slices.DeleteFunc(env, func(e api.ContainerSetting) bool { return e.Name == n }), api.ContainerSetting{Name: n, Value: v})
	}
	fill := func(s string) string {
		return variableRE.ReplaceAllStringFunc(s, func(m string) string {
			if m == "$$" {
				return "$"
			}
			for _, e := range env {
				if e.Name == m[2:len(m)-1] {
					return e.Value
				}
			}
			return m
		})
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
					set(word(e, "prefix")+n, v[n])
				}
			}
		}
	}
	for _, e := range list(x, "env") {
		n, ref := word(e, "name"), part(e, "valueFrom")
		switch {
		case ref == nil:
			set(n, fill(word(e, "value")))
		case ref["configMapKeyRef"] != nil || ref["secretKeyRef"] != nil:
			kind, r := "ConfigMap", part(ref, "configMapKeyRef")
			if r == nil {
				kind, r = "Secret", part(ref, "secretKeyRef")
			}
			if v, ok := from(kind, r, word(r, "key"))[word(r, "key")]; ok {
				set(n, v)
			}
		case word(part(ref, "fieldRef"), "fieldPath") == "metadata.name":
			set(n, name(o))
		case word(part(ref, "fieldRef"), "fieldPath") == "metadata.namespace":
			set(n, space(o))
		default:
			k.problem("%s: the value of %s comes from something that does not exist here", at, n)
		}
	}
	if len(env) > 0 {
		out.Environment = &env
	}
	var args []string
	l, _ := x["args"].([]any)
	for _, a := range l {
		args = append(args, fill(fmt.Sprint(a)))
	}
	if args != nil {
		out.Arguments = &args
	}

	var dirs []string
	for _, v := range list(x, "volumeMounts") {
		n := word(v, "name")
		what, ok := volumes[n]
		if !ok {
			k.problem("%s: there is no volume %s", at, n)
		}
		if what == "" {
			continue // told already
		}
		// Each directory here has data of its own.
		key, who := n+"/"+word(v, "subPath"), name(o)+" "+word(x, "name")+" "+word(v, "mountPath")
		if strings.HasPrefix(what, "claim ") {
			key = what + "/" + word(v, "subPath")
			if other := k.claims[key]; other != "" && other != who {
				k.problem("%s: the volume %s is used in two places, and they cannot share data on this firewall", at, n)
			}
			k.claims[key] = who
		} else if other := used[key]; other != "" {
			k.problem("%s: the volume %s is used in two places, and they cannot share data on this firewall", at, n)
		}
		used[key] = who
		dirs = append(dirs, word(v, "mountPath"))
	}
	if dirs != nil {
		out.Volumes = &dirs
	}
	return out
}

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

func (k *kube) service(o object) {
	at, spec := title(o), part(o, "spec")
	k.only(at, spec, "type selector ports clusterIP clusterIPs loadBalancerIP loadBalancerClass sessionAffinity externalTrafficPolicy internalTrafficPolicy ipFamilies ipFamilyPolicy publishNotReadyAddresses allocateLoadBalancerNodePorts")
	s := kubeService{space: space(o), name: name(o), selector: words(spec, "selector"), address: word(spec, "loadBalancerIP")}
	switch word(spec, "type") {
	case "", "ClusterIP":
	case "LoadBalancer":
		s.balanced = true
	default:
		k.problem("%s: the type %s is not possible on this firewall. Use LoadBalancer", at, word(spec, "type"))
	}
	if !model.ContainerName(s.name) {
		k.problem("%s: use up to 31 small letters, digits and dashes for the name", at)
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
	x := kubeIngress{space: space(o), name: name(o), tls: map[string]string{}}
	if !model.ContainerName(x.name) {
		k.problem("%s: use up to 31 small letters, digits and dashes for the name", at)
	}
	for n, v := range words(part(o, "metadata"), "annotations") {
		if strings.HasSuffix(n, "/backend-protocol") {
			x.encrypted = strings.EqualFold(v, "HTTPS")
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
			if q.path == "/" {
				q.path = ""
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
	Containers, Offered, Notes []string
}

// Apply puts what the Kubernetes file in r describes into c, or takes it out.
func Apply(c *model.Config, r api.KubernetesFile, s Surroundings) (Offered, error) {
	k := &kube{text: r.Text, values: map[string]map[string]string{}, claims: map[string]string{}}
	k.read()
	out := Offered{}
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
	} else if i, ok := model.FindInterface(model.Effective(*c), iface); !ok || !connects(i) {
		return out, fmt.Errorf("%s is not a bridge with a fixed address", iface)
	}
	k.containers(c, iface)
	if err := k.err(); err != nil {
		return out, err
	}
	if err := Assign(c, s); err != nil {
		return out, err
	}
	k.names(c)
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
	m := &maker{kube: k, c: c, s: s, iface: iface, zone: zoneOf(*c, iface), from: from, internet: outside(*c), made: map[string]bool{}}
	for _, x := range k.services {
		if x.balanced {
			m.balance(x)
		}
	}
	for _, x := range k.ingress {
		m.publish(x, model.Str(r.Certificate))
	}
	m.sweep()
	out.Offered, out.Notes = m.offered, k.notes
	return out, k.err()
}

func (k *kube) err() error {
	if len(k.problems) == 0 {
		return nil
	}
	l := k.problems
	if len(l) > 12 {
		l = append(slices.Clone(l[:12]), fmt.Sprintf("And %d more", len(l)-12))
	}
	return errors.New(strings.Join(l, ".\n"))
}

func ours(description *string) bool { return model.Str(description) == fromFile }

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
		if !ours(l[i].Description) {
			k.problem("There is already a container %s, which no Kubernetes file made", x.Name)
			continue
		}
		x.Uuid, x.HostPart, x.WaitFor = l[i].Uuid, l[i].HostPart, l[i].WaitFor
		if l[i].Interface == iface {
			x.Address = l[i].Address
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

// behind lists the pods of a service.
func (k *kube) behind(s kubeService) []kubePod {
	var out []kubePod
	for _, p := range k.pods {
		fits := p.space == s.space
		for n, v := range s.selector {
			fits = fits && p.labels[n] == v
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
			} else if hosts[i].Address != to {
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
	c        *model.Config
	s        Surroundings
	iface    string
	zone     string
	from     []string
	internet map[string]bool
	made     map[string]bool // names of policies and server pools
	offered  []string
}

const balancedSuffix = "-lb"

// address gives the firewall one more address, called object. The one from before stays.
func (m *maker) address(object, want, about string) string {
	e := model.Effective(*m.c)
	for _, x := range e.Addresses {
		if v := model.List(x.Values); x.Name == object && len(v) == 1 && (want == "" || v[0] == want) {
			return v[0]
		}
	}
	if named(*m.c, object) {
		if want == "" {
			m.problem("There is already an address object %s", object)
			return ""
		}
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
	p.Description, p.Action, p.To = model.Ptr(fromFile), api.PolicyActionAllow, m.zone
	m.made[p.Name] = true
	i := slices.IndexFunc(m.c.Policies, func(x api.Policy) bool { return x.Name == p.Name })
	switch {
	case i < 0:
		m.c.Policies = insert(*m.c, p)
	case !ours(m.c.Policies[i].Description):
		m.problem("There is already a policy %s", p.Name)
	default:
		m.c.Policies = slices.Clone(m.c.Policies)
		x := &m.c.Policies[i]
		x.From, x.To, x.Services, x.Destinations, x.SendTo = p.From, p.To, p.Services, p.Destinations, p.SendTo
	}
}

// pool makes the server pool for a port of a service.
func (m *maker) pool(s kubeService, p kubePort, encrypted bool) string {
	name := fmt.Sprintf("%s-%d", s.name, p.port)
	x := api.ServerPool{Name: name, Description: model.Ptr(fromFile), Servers: []api.PublishedServer{}}
	for _, pod := range m.behind(s) {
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
	case !ours(l[i].Description):
		m.problem("There is already a server pool %s", name)
	default:
		l[i].Servers, l[i].ServerTls = x.Servers, x.ServerTls
	}
	m.c.ServerPools, m.made[name] = &l, true
	return name
}

// balance lets the load balancer answer for a service.
func (m *maker) balance(s kubeService) {
	object, at := s.name+balancedSuffix, ""
	own := func(z string) bool { return s.address != "" || !m.internet[z] }
	if slices.ContainsFunc(m.from, own) {
		if at = m.address(object, s.address, "Where the load balancer answers for "+s.name); at == "" {
			return
		}
	}
	for _, p := range s.ports {
		service := fmt.Sprintf("%s-%s-%d", s.name, p.protocol, p.port)
		i := slices.IndexFunc(m.c.Services, func(x api.Service) bool { return x.Name == service })
		if i < 0 {
			m.c.Services = append(slices.Clone(m.c.Services), api.Service{Name: service, Description: model.Ptr(fromFile), Protocol: api.ServiceProtocol(p.protocol), Ports: &[]string{strconv.Itoa(p.port)}})
		} else if !ours(m.c.Services[i].Description) {
			m.problem("There is already a service %s", service)
		}
		m.made[service] = true
		to := api.SendTo{}
		if p.protocol == "udp" {
			// The proxy knows only TCP, so the rules forward this.
			pods := m.behind(s)
			if len(pods) != 1 {
				m.problem("Service %s: UDP can go to one program only", s.name)
				continue
			}
			to.Address, to.Port = model.Ptr(addressOf(*m.c, pods[0].container.Name)), model.Ptr(strconv.Itoa(m.port(s, p, pods[0])))
		} else {
			to.Pool, to.Mode = model.Ptr(m.pool(s, p, false)), model.Ptr(api.SendToModeTcp)
		}
		for _, z := range m.from {
			x := api.Policy{Name: fmt.Sprintf("%s-to-%s", z, service), From: z, Services: &[]string{service}, SendTo: model.Ptr(to)}
			if own(z) {
				x.Destinations = &[]string{object}
			} else if !slices.ContainsFunc(m.c.Policies, func(y api.Policy) bool { return y.Name == x.Name }) {
				if by := model.Occupied(model.Effective(*m.c), z, netip.Addr{}, p.protocol, p.port); by != "" {
					m.problem("Service %s: port %d is already used by %s in the zone %s", s.name, p.port, by, z)
				}
			}
			m.policy(x)
		}
		if at != "" {
			m.offered = append(m.offered, fmt.Sprintf("%s:%d (%s)", at, p.port, p.protocol))
		}
	}
	if slices.ContainsFunc(m.from, func(z string) bool { return !own(z) }) {
		m.tell("From the internet, %s answers at the internet address of this firewall.", s.name)
	}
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
	object := x.name + webSuffix
	inside := slices.ContainsFunc(m.from, func(z string) bool { return !m.internet[z] })
	if inside && m.address(object, "", "Where the proxy answers for "+x.name) == "" {
		return
	}
	if want != "" && m.certificate("", want, "") != want {
		m.problem("There is no certificate %q", want)
		return
	}
	for n, q := range x.rules {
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
		to := api.SendTo{Pool: model.Ptr(m.pool(s, s.ports[j], x.encrypted)), HostNames: &[]string{q.host}, Mode: model.Ptr(api.SendToModeHttp)}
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
			p := api.Policy{Name: fmt.Sprintf("%s-to-%s%s-%d", z, x.name, webSuffix, n+1), From: z, Services: &[]string{service}, SendTo: model.Ptr(to)}
			if !m.internet[z] {
				p.Destinations = &[]string{object}
			}
			m.policy(p)
		}
		if at := service + "://" + q.host + q.path; !slices.Contains(m.offered, at) {
			m.offered = append(m.offered, at)
		}
		hosts := model.List(m.c.Dns.Hosts)
		if inside && !slices.ContainsFunc(hosts, func(h api.DnsHost) bool { return strings.EqualFold(h.Name, q.host) }) && !strings.Contains(q.host, "*") {
			m.c.Dns.Hosts = model.Ptr(append(slices.Clone(hosts), api.DnsHost{Name: q.host, Address: object}))
		}
	}
	if slices.ContainsFunc(m.from, func(z string) bool { return m.internet[z] }) {
		m.tell("For the internet, let the names of %s lead to the internet address of this firewall at your DNS provider.", x.name)
	}
}

// belongs reports whether the policy, server pool or service called s came from the
// services and ingresses of the file.
func (k *kube) belongs(s string) bool {
	_, to, isPolicy := strings.Cut(s, "-to-")
	for _, x := range k.services {
		for _, n := range []string{s, to} {
			if rest, ok := strings.CutPrefix(n, x.name+"-"); ok && (n == s || isPolicy) {
				rest = strings.TrimPrefix(strings.TrimPrefix(rest, "tcp-"), "udp-")
				if _, err := strconv.Atoi(rest); err == nil {
					return true
				}
			}
		}
	}
	for _, x := range k.ingress {
		if rest, ok := strings.CutPrefix(to, x.name+webSuffix+"-"); ok && isPolicy {
			if _, err := strconv.Atoi(rest); err == nil {
				return true
			}
		}
	}
	return false
}

// sweep removes what an earlier version of the file made and this one does not.
func (m *maker) sweep() { m.drop(m.c, m.made) }

func (k *kube) drop(c *model.Config, keep map[string]bool) {
	gone := func(name string, description *string) bool {
		return ours(description) && !keep[name] && k.belongs(name)
	}
	c.Policies = slices.DeleteFunc(slices.Clone(c.Policies), func(x api.Policy) bool { return gone(x.Name, x.Description) })
	pools := slices.DeleteFunc(slices.Clone(model.List(c.ServerPools)), func(x api.ServerPool) bool { return gone(x.Name, x.Description) })
	if c.ServerPools = &pools; len(pools) == 0 {
		c.ServerPools = nil
	}
	c.Services = slices.DeleteFunc(slices.Clone(c.Services), func(x api.Service) bool { return gone(x.Name, x.Description) })
}

// takeAway removes all that the file made.
func (k *kube) takeAway(c *model.Config) {
	gone := map[string]bool{} // what names in DNS can lead to
	var notes []string
	l := slices.Clone(model.Containers(*c))
	for _, p := range k.pods {
		if i := slices.IndexFunc(l, func(x api.Container) bool { return x.Name == p.container.Name }); i >= 0 && ours(l[i].Description) {
			gone[l[i].Address] = true
			notes = append(notes, l[i].Address)
			l = slices.Delete(l, i, i+1)
		}
	}
	c.Containers = &l
	k.drop(c, nil)
	var objects []string
	for _, x := range k.services {
		objects = append(objects, x.name+balancedSuffix)
	}
	for _, x := range k.ingress {
		objects = append(objects, x.name+webSuffix)
	}
	for _, o := range objects {
		gone[o] = true
	}
	known := map[string]bool{}
	for _, s := range k.services {
		known[s.name] = true
		for _, n := range s.long() {
			known[n] = true
		}
	}
	for _, x := range k.ingress {
		for _, r := range x.rules {
			known[r.host] = true
		}
	}
	hosts := slices.DeleteFunc(slices.Clone(model.List(c.Dns.Hosts)), func(h api.DnsHost) bool { return gone[h.Address] && known[strings.ToLower(h.Name)] })
	if c.Dns.Hosts = &hosts; len(hosts) == 0 {
		c.Dns.Hosts = nil
	}
	// What something else still uses stays.
	try := func(change func(*model.Config)) {
		next := *c
		change(&next)
		if len(model.Validate(next)) <= len(model.Validate(*c)) {
			*c = next
		}
	}
	for _, o := range objects {
		if k.isOurs(*c, o) {
			try(func(n *model.Config) { takeAddress(n, o) })
		}
	}
	for _, n := range notes {
		try(func(x *model.Config) { forget(x, n) })
	}
}

// isOurs reports whether the address object called name has the text that address gives it.
func (k *kube) isOurs(c model.Config, name string) bool {
	about := func(d *string) bool { return strings.HasPrefix(model.Str(d), "Where the ") }
	return slices.ContainsFunc(c.Addresses, func(x api.Address) bool { return x.Name == name && about(x.Description) }) ||
		slices.ContainsFunc(model.List(c.Allocations), func(x api.Allocation) bool { return x.Name == name && about(x.Description) })
}
