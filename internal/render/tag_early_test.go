package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestTagIsSetBeforeTheSenderIsChosen(t *testing.T) {
	c := appsConfig()
	c.System.IdentifyApps = model.Ptr(true)
	c.Tags = &[]api.Tag{{Name: "bulk", Number: 9}}
	c.Policies[0].SetTag = model.Ptr("bulk") // whatever the app is
	c.Policies[3].SetTag = model.Ptr("bulk") // only for some apps
	rules := Render(c, nil).Ruleset(nil)
	first, tag, wait := chain(rules, "app_first"), "or 0x9", "goto wait_for_app"
	if at := strings.Index(first, tag); at < 0 || at > strings.Index(first, wait) {
		t.Errorf("the tag comes after the wait for the app:\n%s", first)
	}
	if work := chain(rules, "app_work"); strings.Index(work, tag) < strings.Index(work, wait) {
		t.Errorf("the tag comes before the app is known:\n%s", work)
	}
}
