package platform

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/deviceplugin"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

// full sets every field below v, also those that somebody adds later.
func full(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		full(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			full(v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		full(v.Index(0))
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(7)
	}
}

func listOf(v any) []any {
	l, _ := v.([]any)
	return l
}

// TestNothingOpensTheFirewall fails when a setting of a container reaches a part of its pod
// that is not in these lists. Whoever adds to them has to look first whether an app can use
// it to get to the firewall or to other apps, and whether guard must allow it. CONTRIBUTING.md
// has the rules.
func TestNothingOpensTheFirewall(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) { opensNothing(t, api.StorageProfileTypeIscsi, false) })
	// What is on a file share has no other users than those of the firewall.
	t.Run("file share", func(t *testing.T) { opensNothing(t, api.StorageProfileTypeNfs, true) })
}

func opensNothing(t *testing.T, kind api.StorageProfileType, hostUsers bool) {
	var x api.Container
	full(reflect.ValueOf(&x).Elem())
	x.Name, x.Address, x.Interface, x.WaitFor = "app", "192.168.50.10", "apps", model.Ptr("192.168.50.11:5432")
	(*x.Companions)[0].Name = "db"
	x.MemoryMb = model.Ptr(512)
	x.HostDevices = &[]api.ContainerDevice{{Device: "stick"}, {Device: "radio"}, {Device: "gpu"}}
	x.VirtualFunctions = &[]api.ContainerVirtualFunction{{Name: "fast", Interface: "port"}}
	(*x.Companions)[0].HostDevices = nil
	c := model.Config{
		Interfaces: []api.Interface{{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}},
			{Name: "port", Type: api.InterfaceTypeEthernet, VirtualFunctions: model.Ptr(2)}},
		Containers: &[]api.Container{x},
		// One that Kubernetes hands out. Bluetooth is shared, and adds a directory with a socket.
		StorageProfiles: &[]api.StorageProfile{{Uuid: model.Ptr("p"), Name: "x", Type: kind}},
		HostDevices:     &[]api.HostDevice{{Name: "stick", Device: "usb:10c4:ea60:0001"}, {Name: "radio", Device: "bluetooth:0a12:0001"}, {Name: "gpu", Device: "gpu:1002:13c0"}},
	}
	b, err := json.Marshal(userContainer(c, x, nil, func(string) string { return "since" }))
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Spec struct {
			Template struct {
				Metadata map[string]any
				Spec     map[string]any
			}
		}
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	only := func(where string, m map[string]any, allowed ...string) {
		t.Helper()
		for k := range m {
			if !slices.Contains(allowed, k) {
				t.Errorf("%s has %s, which nobody judged yet", where, k)
			}
		}
	}
	pod := out.Spec.Template.Spec
	only("the pod", pod, "hostUsers", "securityContext", "automountServiceAccountToken", "enableServiceLinks", "tolerations", "dnsPolicy", "dnsConfig",
		"initContainers", "containers", "volumes", "hostAliases")
	if pod["hostUsers"] != hostUsers || pod["automountServiceAccountToken"] != false || pod["enableServiceLinks"] != false {
		t.Error("root of the container is root of the firewall, or it gets a key to Kubernetes")
	}
	if _, ok := out.Spec.Template.Metadata["labels"].(map[string]any)[hostUsersLabel]; ok != hostUsers {
		t.Error("the label for users of the firewall is wrong")
	}
	all := append(pod["initContainers"].([]any), pod["containers"].([]any)...)
	if len(all) != 3 {
		t.Fatalf("%d containers", len(all))
	}
	for _, v := range all {
		m := v.(map[string]any)
		name := m["name"].(string)
		only(name, m, "name", "image", "imagePullPolicy", "env", "volumeMounts", "securityContext", "command", "args", "workingDir", "resources", "restartPolicy")
		s := m["securityContext"].(map[string]any)
		only(name+".securityContext", s, "privileged", "seccompProfile", "capabilities", "runAsUser", "runAsGroup", "readOnlyRootFilesystem", "allowPrivilegeEscalation")
		rights := s["capabilities"].(map[string]any)
		if hostUsers {
			only(name+".capabilities", rights, "drop", "add")
			for _, r := range listOf(rights["add"]) {
				if !slices.Contains(needed, r.(string)) {
					t.Errorf("%s has the right %s", name, r)
				}
			}
			if !reflect.DeepEqual(rights["drop"], []any{"ALL"}) || s["allowPrivilegeEscalation"] != false {
				t.Errorf("%s keeps rights that it does not need: %v", name, s)
			}
		} else {
			only(name+".capabilities", rights, "drop")
		}
		if s["privileged"] == true {
			t.Errorf("%s is privileged", name)
		}
		if name == model.WaitName {
			continue
		}
		limits := m["resources"].(map[string]any)["limits"].(map[string]any)
		only(name+".limits", limits, "memory", "ephemeral-storage", deviceplugin.Domain+"stick", deviceplugin.Domain+"gpu") // chosen by the user, one by one
		if limits["memory"] == nil || limits["ephemeral-storage"] == nil {
			t.Errorf("%s has no limits: %v", name, limits)
		}
	}
	for _, v := range pod["volumes"].([]any) {
		m := v.(map[string]any)
		only("a volume", m, "name", "hostPath", "emptyDir")
		if e, ok := m["emptyDir"].(map[string]any); ok {
			if e["medium"] != "Memory" || e["sizeLimit"] == nil {
				t.Errorf("a directory without a limit: %v", e)
			}
			continue
		}
		p := m["hostPath"].(map[string]any)["path"].(string)
		if !strings.HasPrefix(p, render.VolumesDir+"/app/") && !strings.HasPrefix(p, containerFiles+"/app/") && !strings.HasPrefix(p, storage.Dir+"/disks/") && p != render.BluetoothDir {
			t.Errorf("it reaches %s", p)
		}
	}
}

// A container without a limit of its own still has one.
func TestEveryContainerHasLimits(t *testing.T) {
	p := program(api.ContainerCompanion{Name: "x", Image: "x"}, "x", "/x", nil, &[]object{}, nil)
	l := p["resources"].(object)["limits"].(object)
	if l["memory"] == "0Mi" || l["memory"] == nil || l["ephemeral-storage"] != ownLayer {
		t.Errorf("%v", l)
	}
}
