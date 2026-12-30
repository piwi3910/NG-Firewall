package platform

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func TestContainersStayInTheirPlace(t *testing.T) {
	bridge := api.Interface{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}}
	c := model.Config{Interfaces: []api.Interface{bridge}, Containers: &[]api.Container{
		{Name: "one", Image: "x:1", Interface: "apps", Address: "192.168.50.10", Volumes: &[]string{"/data"}, Arguments: &[]string{"$(HOME)"}},
		{Name: "two", Image: "x:1", Interface: "apps", Address: "192.168.50.11", Disabled: model.Ptr(true)}}}
	hash := func() string {
		w := workloads(c, nil)
		if len(w) != 1 {
			t.Fatalf("%d workloads", len(w))
		}
		if _, ns, name := place(w[0]); ns != UserNamespace || name != "one" {
			t.Errorf("%s in %s", name, ns)
		}
		return w[0]["spec"].(object)["template"].(object)["metadata"].(object)["annotations"].(object)[hashNote].(string)
	}
	first := hash()
	b, _ := json.Marshal(workloads(c, nil))
	for _, want := range []string{`"hostUsers":false`, `"automountServiceAccountToken":false`, `"path":"/var/lib/ngfw-volumes/one/data"`, `"$$(HOME)"`} {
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

func TestGivesUp(t *testing.T) {
	for shown, want := range map[string]bool{"0\nactive\n": false, "2\nactivating\n": false, "3\nactivating\n": true, "0\nfailed\n": true, "": false} {
		if got := givesUp(shown); got != want {
			t.Errorf("%q: %v", shown, got)
		}
	}
}
