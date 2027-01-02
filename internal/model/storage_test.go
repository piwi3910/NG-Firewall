package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestStorageProfiles(t *testing.T) {
	nfs := api.StorageProfile{Name: "nas", Type: api.StorageProfileTypeNfs, Server: Ptr("192.0.2.5"), Share: Ptr("/volume1/apps")}
	lun := api.StorageProfile{Name: "san", Type: api.StorageProfileTypeIscsi, Server: Ptr("nas.example.com:3260"), Target: Ptr("iqn.2005-10.org.freenas.ctl:apps")}
	true1 := api.StorageProfile{Name: "true", Type: api.StorageProfileTypeTruenas, Server: Ptr("nas.example.com"), Username: Ptr("fw"), ApiKey: Ptr("1-x"), Pool: Ptr("tank"), Dataset: Ptr("guard")}
	for _, v := range []struct {
		name, want string
		profile    api.StorageProfile
		edit       func(p *api.StorageProfile, d *api.ContainerDisk, c *Config)
	}{
		{"nfs", "", nfs, nil},
		{"iscsi", "", lun, nil},
		{"truenas", "", true1, nil},
		{"a folder that exists", "", nfs, func(_ *api.StorageProfile, d *api.ContainerDisk, _ *Config) { d.Folder = Ptr("media/films") }},
		{"no profile", "nowhere", nfs, func(_ *api.StorageProfile, d *api.ContainerDisk, _ *Config) { d.Profile = "nowhere" }},
		{"out of the share", "not a folder", nfs, func(_ *api.StorageProfile, d *api.ContainerDisk, _ *Config) { d.Folder = Ptr("../etc") }},
		{"a folder on a LUN", "Only NFS and SMB", lun, func(_ *api.StorageProfile, d *api.ContainerDisk, _ *Config) { d.Folder = Ptr("films") }},
		{"more options in the share", "exported path", nfs, func(p *api.StorageProfile, _ *api.ContainerDisk, _ *Config) { p.Share = Ptr("/a,suid") }},
		{"a server that is an option", "not a name", nfs, func(p *api.StorageProfile, _ *api.ContainerDisk, _ *Config) { p.Server = Ptr("-o remount") }},
		{"a target that is none", "not the name of a target", lun, func(p *api.StorageProfile, _ *api.ContainerDisk, _ *Config) { p.Target = Ptr("apps") }},
		{"a short secret", "12 characters", lun, func(p *api.StorageProfile, _ *api.ContainerDisk, _ *Config) {
			p.Username, p.Password = Ptr("a"), Ptr("short")
		}},
		{"a deeper dataset", "directly below the pool", true1, func(p *api.StorageProfile, _ *api.ContainerDisk, _ *Config) { p.Dataset = Ptr("a/b") }},
		{"a LUN in a cluster", "Only one member", lun, func(_ *api.StorageProfile, _ *api.ContainerDisk, c *Config) {
			c.Cluster = &api.Cluster{Members: &[]api.ClusterMember{{Name: "one"}, {Name: "two"}}}
		}},
		{"twice the same place", "", nfs, func(_ *api.StorageProfile, d *api.ContainerDisk, c *Config) {
			(*c.Containers)[0].Volumes = &[]string{"/downloads"}
		}},
	} {
		p, d := v.profile, api.ContainerDisk{Path: "/downloads", Profile: v.profile.Name}
		c := Config{Interfaces: []api.Interface{{Name: "apps", Type: api.InterfaceTypeBridge, Mode: "static", Addresses: &[]string{"192.168.50.1/24"}}},
			Containers: &[]api.Container{{Name: "gonzo", Image: "x:1", Interface: "apps", Address: "192.168.50.10"}}}
		if v.edit != nil {
			v.edit(&p, &d, &c)
		}
		(*c.Containers)[0].Disks = &[]api.ContainerDisk{d}
		c.StorageProfiles = &[]api.StorageProfile{p}
		var out []string
		for _, p := range Validate(c) {
			if at := strings.Join(p.Path, "."); strings.Contains(at, "storageProfiles") || strings.Contains(at, "containers") {
				out = append(out, p.Message)
			}
		}
		got := strings.Join(out, "\n")
		if v.name == "twice the same place" {
			if got == "" {
				t.Error("a volume and a disk at the same path are fine")
			}
			continue
		}
		if (v.want == "") != (got == "") || !strings.Contains(got, v.want) {
			t.Errorf("%s: %q, not %q", v.name, got, v.want)
		}
	}
}

func TestNamesOfDisksStay(t *testing.T) {
	x := api.Container{Name: "a", Disks: &[]api.ContainerDisk{{Uuid: Ptr("u1"), Path: "/d", Profile: "nas"}}}
	before := DisksOf(x)[0].ID
	x.Name = "b"
	if DisksOf(x)[0].ID != before {
		t.Error("another name makes another disk")
	}
	p := api.StorageProfile{Uuid: Ptr("u2"), Name: "nas", Type: api.StorageProfileTypeNfs}
	id := StorageID(p)
	p.Name = "nas2"
	if StorageID(p) != id {
		t.Error("another name makes another profile")
	}
	p.Type = api.StorageProfileTypeTruenas
	if StorageID(p) == id {
		t.Error("volumes of TrueNAS count as directories")
	}
}
