package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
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
	} else if !Mails(List(v.c.Alerts)[i]) {
		v.add(at("reporting", "email"), "The alert %q does not send email", *r.Email)
	}
}

// Mails says whether a channel sends email.
func Mails(a api.AlertTarget) bool {
	return a.Type == api.AlertTargetTypeEmail || a.Type == api.AlertTargetTypeMicrosoft365 || a.Type == api.AlertTargetTypeGoogle
}
