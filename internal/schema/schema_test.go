package schema

import (
	"os"
	"strings"
	"testing"
)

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

// Every part that a shared configuration can have needs a page that can edit it
// there: one with share and of in the menu of the web interface.
func TestSharedPartsHaveAPage(t *testing.T) {
	b, err := os.ReadFile("../../web/src/main.tsx")
	if err != nil {
		t.Fatal(err)
	}
	var pages []string
	for _, l := range strings.Split(string(b), "\n") {
		if _, of, ok := strings.Cut(l, " of: ["); ok && strings.Contains(l, "share: true") {
			pages = append(pages, of)
		}
	}
	all := strings.Join(pages, "\n")
	for _, c := range Root.At("central.shared.config").Children {
		if !strings.Contains(all, `"`+c.JSON+`"`) {
			t.Errorf("no page in web/src/main.tsx edits %s in a shared configuration", c.JSON)
		}
	}
}
