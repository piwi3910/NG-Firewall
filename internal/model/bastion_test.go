package model_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestBastion(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILDKlLKLoyaUZwOiYPKkKhogcIA4srbraiQFtmOi1AXL ann@laptop"
	c := engine.FirstConfig([]string{"a0", "b0"})
	c.Bastion = &api.Bastion{Enabled: model.Ptr(true), From: &[]string{"inside"}}
	c.Users = append(c.Users, api.User{Name: "ann", SshKeys: &[]api.SshKey{{Name: "laptop", Key: key}}})
	c.SshServers = &[]api.SshServer{{Name: "nas", Address: "nas.home.arpa", Users: &[]string{"ann"}, HostKey: model.Ptr(key)}}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	for want, change := range map[string]func(c *model.Config){
		"bastion from":                 func(c *model.Config) { c.Bastion.From = nil },
		"bastion port":                 func(c *model.Config) { c.Bastion.Port = model.Ptr(443) },
		"bastion sources":              func(c *model.Config) { c.Bastion.Sources = &[]string{"nowhere"} },
		"sshServers nas address":       func(c *model.Config) { (*c.SshServers)[0].Address = "a b" },
		"sshServers nas users":         func(c *model.Config) { (*c.SshServers)[0].Users = &[]string{"bob"} },
		"sshServers nas login":         func(c *model.Config) { (*c.SshServers)[0].Login = model.Ptr("a b") },
		"sshServers nas hostKey":       func(c *model.Config) { (*c.SshServers)[0].HostKey = model.Ptr("ssh-ed25519 x") },
		"sshServers nas tunnel":        func(c *model.Config) { s := &(*c.SshServers)[0]; s.Record, s.Tunnel = model.Ptr(true), model.Ptr(true) },
		"users ann sshKeys laptop key": func(c *model.Config) { (*c.Users[1].SshKeys)[0].Key = `command="x" ` + key },
	} {
		c := model.Clone(c)
		change(&c)
		p := model.Validate(c)
		if len(p) == 0 || !slices.ContainsFunc(p, func(x api.Problem) bool { return strings.Join(x.Path, " ") == want }) {
			t.Errorf("%s: %v", want, p)
		}
	}
	// Who reaches which server is for administrators to decide.
	d := model.Clone(c)
	(*d.SshServers)[0].Users = &[]string{"admin"}
	if !model.AccessChanged(model.Diff(c, d)) {
		t.Error("an operator could change the servers")
	}
}
