package model

import (
	"slices"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// Reports tells whether the firewall keeps records of all connections.
func Reports(c Config) bool { return c.Reporting != nil && Bool(c.Reporting.Enabled) }

// IdentifiesAll reports whether the app of every allowed connection is wanted,
// and not only where a policy depends on it.
func IdentifiesAll(c Config) bool { return Bool(c.System.IdentifyApps) || Reports(c) }

func (v *checker) reporting() {
	r := v.c.Reporting
	if r == nil || Str(r.Email) == "" {
		return
	}
	i := slices.IndexFunc(List(v.c.Alerts), func(a api.AlertTarget) bool { return a.Name == *r.Email })
	if i < 0 {
		v.add(at("reporting", "email"), "There is no alert named %q", *r.Email)
	} else if List(v.c.Alerts)[i].Type != api.AlertTargetTypeEmail {
		v.add(at("reporting", "email"), "The alert %q does not send email", *r.Email)
	}
}
