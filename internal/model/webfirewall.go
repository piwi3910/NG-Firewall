package model

import (
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Local ports of the web application firewall: where requests come in, and
// where the reverse proxy waits for them afterwards.
const (
	WebFirewallPort  = 28004
	WebFirewallAfter = 28005
)

// Protects reports whether requests for s are inspected.
func Protects(s api.PublishedService) bool {
	return !Bool(s.Disabled) && (s.Mode == "https" || s.Mode == "http") && s.Protection != nil && s.Protection.Mode != nil && *s.Protection.Mode != ""
}

// Protected lists the services whose requests are inspected.
func Protected(c Config) []api.PublishedService {
	return slices.DeleteFunc(Published(c), func(s api.PublishedService) bool { return !Protects(s) })
}

// WebFieldRE has the names of parameters, cookies and headers that an
// exception can have. They end up in the rules of the engine.
var WebFieldRE = regexp.MustCompile(`^[A-Za-z0-9_.$@\[\]-]{1,100}$`)

func (v *checker) webFirewall() {
	if w := v.c.WebFirewall; w != nil && w.OnFailure != nil && *w.OnFailure != "" && !w.OnFailure.Valid() {
		v.add(at("webFirewall", "onFailure"), "%q is not a choice", *w.OnFailure)
	}
	for _, s := range Items(v.c.PublishedServices) {
		if s.Protection != nil {
			v.protection(s, *s.Protection)
		}
	}
}

func (v *checker) protection(s api.PublishedService, x api.WebFirewallProtection) {
	p := func(f ...string) []string {
		return append(at("publishedServices", s.Name, "protection"), f...)
	}
	mode := ""
	if x.Mode != nil {
		mode = string(*x.Mode)
	}
	switch {
	case mode == "":
	case !x.Mode.Valid():
		v.add(p("mode"), "%q is not a mode", mode)
	case s.Mode != "https" && s.Mode != "http":
		v.add(p("mode"), "Only https and http services can be protected, because the firewall cannot read the requests of others")
	}
	v.protects(x, p)
}

// protects checks how to look for attacks, as a profile says it.
func (v *checker) protects(x api.WebFirewallProtection, p func(...string) []string) {
	if n := x.Level; n != nil && (*n < 1 || *n > 4) {
		v.add(p("level"), "The level must be between 1 and 4")
	}
	for i, a := range List(x.Apps) {
		if !a.Valid() {
			v.add(p("apps"), "There are no ready-made exceptions for %q", a)
		} else if slices.Contains((*x.Apps)[:i], a) {
			v.add(p("apps"), "%q is listed twice", a)
		}
	}
	l := List(x.Exceptions)
	if len(l) > 500 {
		v.add(p("exceptions"), "A service can have up to 500 exceptions")
	}
	seen := map[string]bool{}
	for _, e := range l {
		ep := func(f string) []string { return p("exceptions", e.Name, f) }
		if !nameRE.MatchString(e.Name) {
			v.add(ep("name"), "%q is not a valid name. %s", e.Name, nameRule)
		}
		if seen[e.Name] {
			v.add(ep("name"), "%q is used twice", e.Name)
		}
		seen[e.Name] = true
		if e.Rule == nil && Str(e.Field) == "" && strings.TrimRight(Str(e.Path), "/") == "" {
			v.add(ep("rule"), "Enter a rule, a field or a path. Without any, turn the protection off instead")
		}
		// 949 only adds up what the others found.
		if n := e.Rule; n != nil && *n != 10001 && (*n < 200000 || *n > 999999 || *n >= 949000 && *n < 950000) {
			v.add(ep("rule"), "%d is not a rule that can have exceptions. The log shows the number of each rule", *n)
		}
		if f := Str(e.Field); f != "" && !WebFieldRE.MatchString(f) {
			v.add(ep("field"), "%q is not the name of a parameter, cookie or header", f)
		}
		if f := Str(e.Path); f != "" && !pathRE.MatchString(f) {
			v.add(ep("path"), "%q is not a path, such as /admin", f)
		}
	}
}
