package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestChangedLimits(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	old := api.TokenStatus{Name: "k", Approval: model.Ptr(true), Sources: &[]string{"192.0.2.1"}, RequestsPerMinute: model.Ptr(5), Expires: &now, Description: model.Ptr("old")}
	n, err := changedLimits(old, strings.Fields("no source section policies description off 30"), now)
	if err != nil {
		t.Fatal(err)
	}
	if !*n.Approval || n.Sources != nil || *n.RequestsPerMinute != 5 || (*n.Sections)[0] != "policies" || *n.Description != "off" || n.Disabled != nil || !n.Expires.Equal(now.AddDate(0, 0, 30)) {
		t.Errorf("%+v", n)
	}
	if n, _ = changedLimits(old, strings.Fields("off no approval no expiry"), now); !*n.Disabled || n.Approval != nil || n.Expires != nil || n.Sources == nil {
		t.Errorf("%+v", n)
	}
	for _, bad := range []string{"no", "no role", "rate", "rate x", "section users"} {
		if _, err := changedLimits(old, strings.Fields(bad), now); err == nil {
			t.Error(bad)
		}
	}
}
