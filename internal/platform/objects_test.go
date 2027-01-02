package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestContainersStayInTheirPlace(t *testing.T) {
	bridge := api.Interface{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}}
	c := model.Config{Interfaces: []api.Interface{bridge}, Containers: &[]api.Container{
		{Name: "one", Image: "x:1", Interface: "apps", Address: "192.168.50.10", Volumes: &[]string{"/data"}, Arguments: &[]string{"$(HOME)"}, User: model.Ptr(0), WaitFor: model.Ptr("192.168.50.12:5432")},
		{Name: "two", Image: "x:1", Interface: "apps", Address: "192.168.50.11", Disabled: model.Ptr(true)}}}
	hash := func() string {
		w := workloads(c, nil, nil, newDevices().stamp)
		if len(w) != 1 {
			t.Fatalf("%d workloads", len(w))
		}
		if _, ns, name := place(w[0]); ns != UserNamespace || name != "one" {
			t.Errorf("%s in %s", name, ns)
		}
		return w[0]["spec"].(object)["template"].(object)["metadata"].(object)["annotations"].(object)[hashNote].(string)
	}
	first := hash()
	b, _ := json.Marshal(workloads(c, nil, nil, newDevices().stamp))
	for _, want := range []string{`"hostUsers":false`, `"automountServiceAccountToken":false`, `"path":"/var/lib/kvguard-volumes/one/data"`, `"$$(HOME)"`, `"runAsUser":0`, `"args":["wait","192.168.50.12","5432"]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	if strings.Contains(string(b), "hostNetwork") {
		t.Error("a user container has the network of the firewall")
	}
	if hash() != first {
		t.Error("the same container is replaced each time")
	}
	(*c.Containers)[0].Address = "192.168.50.12"
	if hash() == first {
		t.Error("another address does not replace the container")
	}
}

func TestSharedMemoryFollowsTheLimit(t *testing.T) {
	x := api.Container{Name: "nvr", Image: "x:1", Interface: "apps", Address: "192.168.50.10", MemoryMb: model.Ptr(4096), Companions: &[]api.ContainerCompanion{{Name: "db", Image: "y:1"}}}
	pod := func() string {
		b, _ := json.Marshal(userContainer(model.Config{}, x, nil, newDevices().stamp))
		return string(b)
	}
	if got := pod(); !strings.Contains(got, `"sizeLimit":"2048Mi"`) || strings.Count(got, `"mountPath":"/dev/shm"`) != 2 {
		t.Errorf("the programs do not share half of the memory: %s", got)
	}
	x.Volumes = &[]string{"/dev/shm"}
	if strings.Contains(pod(), "emptyDir") {
		t.Error("it covers a directory of the user")
	}
	x.Volumes, x.MemoryMb = nil, nil
	if strings.Contains(pod(), "/dev/shm") {
		t.Error("without a limit it could take all memory of the firewall")
	}
}

func TestCompanionsStartFirst(t *testing.T) {
	c := model.Config{Interfaces: []api.Interface{{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}}}, Containers: &[]api.Container{
		{Name: "wifi", Image: "x:1", Interface: "apps", Address: "192.168.50.10", Volumes: &[]string{"/data"}, WaitFor: model.Ptr("127.0.0.1:27017"),
			Companions: &[]api.ContainerCompanion{{Name: "db", Image: "mongo:8", Volumes: &[]string{"/data"}, Arguments: &[]string{"--quiet"}}}}}}
	b, _ := json.Marshal(workloads(c, nil, nil, newDevices().stamp))
	var w []struct {
		Spec struct {
			Template struct {
				Spec struct {
					InitContainers []struct{ Name, RestartPolicy string }
					Containers     []struct{ Name string }
				}
			}
		}
	}
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	s := w[0].Spec.Template.Spec
	if len(s.InitContainers) != 2 || s.InitContainers[0].Name != "db" || s.InitContainers[0].RestartPolicy != "Always" || s.InitContainers[1].Name != model.WaitName || s.InitContainers[1].RestartPolicy != "" || len(s.Containers) != 1 {
		t.Errorf("%+v", s)
	}
	// The same directory in both is not the same data.
	for _, want := range []string{`"path":"/var/lib/kvguard-volumes/wifi/data"`, `"path":"/var/lib/kvguard-volumes/wifi/companion:db/data"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
}

func TestGivesUp(t *testing.T) {
	for shown, want := range map[string]bool{"0\nactive\n": false, "2\nactivating\n": false, "3\nactivating\n": true, "0\nfailed\n": true, "": false} {
		if got := givesUp(shown); got != want {
			t.Errorf("%q: %v", shown, got)
		}
	}
}

// The filter shares the network of the firewall, so it must have no rights.
func TestDnsFilterHasNoRights(t *testing.T) {
	c := model.Config{DnsFilter: &api.DnsFilter{Enabled: model.Ptr(true)}}
	b, _ := json.Marshal(workloads(c, func(string) string { return "filter:1" }, nil, nil))
	s := string(b)
	for _, want := range []string{`"runAsNonRoot":true`, `"readOnlyRootFilesystem":true`, `"drop":["ALL"]`, `"127.0.0.1:5302"`, `"imagePullPolicy":"Never"`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s in %s", want, s)
		}
	}
	if strings.Contains(s, "privileged") || strings.Contains(s, `"add"`) {
		t.Error("the filter has rights:", s)
	}
}

func TestAiGateway(t *testing.T) {
	c := model.Config{AiGateway: &api.AiGateway{Enabled: model.Ptr(true), Providers: &[]api.AiProvider{{Name: "home", Type: "other", Address: model.Ptr("http://192.0.2.20/v1")}}}}
	file := filepath.Join(t.TempDir(), "secrets.json")
	if o := aiGateway(c, "x", file); len(o) != 0 {
		t.Error("it starts without its secrets")
	}
	if err := os.WriteFile(file, []byte(`{"caller":"a","key":"b","token":"c"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(aiGateway(c, "x", file))
	s := string(b)
	for _, want := range []string{`"--host","127.0.0.1"`, `"runAsNonRoot":true`, `"drop":["ALL"]`, `{"name":"FASTLLM_SSRF_ACCEPT","value":"192.0.2.20"}`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s in %s", want, s)
		}
	}
	if strings.Contains(s, "privileged") || strings.Contains(s, `"add"`) {
		t.Error("the gateway has rights:", s)
	}
	if strings.Contains(s, "CLASSIFIER") {
		t.Error("it takes memory to sort questions that nobody sorts")
	}
	c.AiGateway.PromptClasses = &[]api.AiPromptClass{{Name: "code"}}
	if b, _ = json.Marshal(aiGateway(c, "x", file)); !strings.Contains(string(b), "FASTLLM_CLASSIFIER_MODEL") {
		t.Error("it can't sort questions")
	}
}
