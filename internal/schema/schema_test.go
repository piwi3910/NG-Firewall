package schema

import (
	"strings"
	"testing"
)

func TestOmit(t *testing.T) {
	shared := Root.At("central.shared.config")
	for path, want := range map[string]bool{"policies": true, "apps": true, "system.identifyApps": false, "system.timezone": false, "routing.bgp": true, "routing.routerId": false, "sdwan.sites": true, "sdwan.lines": false, "sdwan.defaultLines": false, "sdwan.privateKey": false, "sdwan.name": false, "zones": false, "central": false} {
		if got := shared.At(path) != nil; got != want {
			t.Errorf("%s can be shared: %v", path, got)
		}
		if Root.At(path) == nil {
			t.Errorf("%s is missing in the configuration itself", path)
		}
	}
}

// The command line has no capital letters in its words.
func TestWords(t *testing.T) {
	var look func(n *Node, path string)
	look = func(n *Node, path string) {
		if n.Name != strings.ToLower(n.Name) {
			t.Errorf("%s needs an x-cli-name", path)
		}
		for _, c := range n.Children {
			look(c, path+" "+c.Name)
		}
	}
	for _, c := range Root.Children {
		look(c, c.Name)
	}
}
