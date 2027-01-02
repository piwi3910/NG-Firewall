package server

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/platform"
)

func TestBackupsOfWorkloadsNeedAnAdministrator(t *testing.T) {
	s, net, _, admin := ready(t)
	m := &platform.Manager{}
	s.Workloads = m.UseBackups(t.TempDir()+"/b.json", s.Offsite)
	net.change(admin, 200, func(c map[string]any) {
		c["users"] = append(c["users"].([]any), map[string]any{"name": "op", "role": "operator", "password": pw})
		c["workloadBackup"] = map[string]any{"password": "only for the backups", "destinations": []any{map[string]any{"name": "nas", "type": "smb", "server": "192.168.1.20", "share": "b", "username": "u", "password": "only for the nas"}}}
	})
	if d := jsonOf(t, net.do("GET", "/config/draft", admin, "", 200)); strings.Contains(d, "only for the") {
		t.Error("the answer shows a password")
	}
	net.commit(admin, 200)
	op := net.signIn("op", pw, "", 200)
	for _, x := range [][3]string{{"POST", "/workload-backups", `{"schedule":"x"}`}, {"DELETE", "/workload-backups/b-1", ""}, {"POST", "/workload-backups/b-1/restore", `{"name":"wiki"}`}} {
		net.do(x[0], x[1], op, x[2], 403)
		net.do(x[0], x[1], "", x[2], 401)
		net.do(x[0], x[1], admin, x[2], map[bool]int{true: 409, false: 404}[x[1] == "/workload-backups"]) // not running here
	}
	net.change(op, 403, func(c map[string]any) { c["workloadBackup"].(map[string]any)["disabled"] = true })
	net.do("POST", "/workload-backups/b-1/restore", admin, `{"name":"wiki","as":"../x"}`, 422)
}

func TestSettingsComeBackFromABackup(t *testing.T) {
	id, free := api.Uuid("6c6f3c52-4c8f-4a51-9a63-6b6c2c0a7d11"), func() error { return nil }
	old := api.Container{Name: "wiki", Uuid: &id, Interface: "eth1", Address: "192.168.1.9"}
	c := model.Config{}
	if err := bring(&c, &old, nil, "wiki", false, free); err != nil || model.Containers(c)[0].Uuid == nil || model.Containers(c)[0].Address != old.Address {
		t.Errorf("%v %+v", err, c.Containers)
	}
	// Next to the first one, it has nothing of it.
	if err := bring(&c, &old, nil, "wiki-old", true, free); err != nil {
		t.Fatal(err)
	}
	if x := model.Containers(c)[1]; x.Name != "wiki-old" || x.Uuid != nil || x.Address != "auto" {
		t.Errorf("%+v", x)
	}
	// Somebody else has its address by now.
	c = model.Config{VirtualMachines: &[]api.VirtualMachine{{Name: "vm", Address: old.Address}}}
	if err := bring(&c, &old, nil, "wiki", false, free); err != nil || model.Containers(c)[0].Address != "auto" {
		t.Errorf("%v %+v", err, c.Containers)
	}
}
