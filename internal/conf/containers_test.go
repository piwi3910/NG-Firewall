package conf

import (
	"reflect"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Scripts and files of containers come back from the configuration as they were, both
// from the file and from commands.
func TestContainersKeepTheirFiles(t *testing.T) {
	text := "#!/bin/sh\n\techo \"a b\" 'c' $X \\n; }\r\n\n# é\n"
	x := api.Container{Name: "web", Image: "x:1", Interface: "apps", Address: "192.168.50.10", Command: &[]string{"sh", "-c", text}, Arguments: &[]string{"", "-v"},
		Environment:       &[]api.ContainerSetting{{Name: "A", Value: text}},
		Files:             &[]api.ContainerFile{{Path: "/etc/a b.conf", Text: text}, {Path: "/empty"}},
		Hosts:             &[]api.ContainerHost{{Name: "db", Address: "192.168.50.11"}},
		SharedDirectories: &[]api.ContainerShare{{Path: "/data", Name: "data", ReadOnly: model.Ptr(true)}}}
	want, err := ToTree(api.Config{Containers: &[]api.Container{x}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(File(want))
	if err != nil || !reflect.DeepEqual(got["containers"], want["containers"]) {
		t.Errorf("%v\n%v\n%v", err, got["containers"], want["containers"])
	}
	l, err := Commands(Tree{"containers": want["containers"]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	made := Tree{}
	for _, c := range l {
		ws, err := Split(c)
		if err != nil {
			t.Fatal(c, err)
		}
		if err := Set(made, ws[1:]); err != nil {
			t.Fatal(c, err)
		}
	}
	if !reflect.DeepEqual(made["containers"], want["containers"]) {
		t.Errorf("%v\n%v", made["containers"], want["containers"])
	}
}
