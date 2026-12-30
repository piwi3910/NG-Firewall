package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/central"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// What a central server manages cannot be changed in the screens of the filter.
func TestScreensLeaveManagedSettingsAlone(t *testing.T) {
	guard := func(old, next model.Config) error {
		if len(model.Diff(old, next)) > 0 && next.DnsFilter != nil && model.Bool(next.DnsFilter.Intercept) {
			return &central.Managed{Path: []string{"dnsFilter", "intercept"}}
		}
		return nil
	}
	set := func(f api.DnsFilter) error {
		return guarded(func(c *model.Config) error { c.DnsFilter = &f; return nil }, guard)(&model.Config{})
	}
	if err := set(api.DnsFilter{Enabled: model.Ptr(true)}); err != nil {
		t.Error("a setting of our own is refused:", err)
	}
	var p engine.Problems
	if err := set(api.DnsFilter{Intercept: model.Ptr(true)}); !errors.As(err, &p) || !strings.Contains(p[0].Message, "central server") {
		t.Error("not refused as something that cannot be saved:", err)
	}
}
