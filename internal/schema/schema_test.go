package schema

import "testing"

func TestOmit(t *testing.T) {
	shared := Root.At("central.shared.config")
	for path, want := range map[string]bool{"policies": true, "apps": true, "system.identifyApps": false, "routing.bgp": true, "routing.routerId": false, "sdwan.sites": true, "sdwan.lines": false, "sdwan.defaultLines": false, "sdwan.privateKey": false, "sdwan.name": false, "zones": false, "central": false} {
		if got := shared.At(path) != nil; got != want {
			t.Errorf("%s can be shared: %v", path, got)
		}
		if Root.At(path) == nil {
			t.Errorf("%s is missing in the configuration itself", path)
		}
	}
}
