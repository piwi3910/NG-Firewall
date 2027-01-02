package model

import (
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Ended reports whether the time in an expires setting has passed. A time that
// cannot be read counts as passed.
func Ended(expires *string) bool {
	if Str(expires) == "" {
		return false
	}
	end, err := time.Parse(time.RFC3339, *expires)
	return err != nil || !time.Now().Before(end)
}

// Off reports whether a user is refused everywhere, because an administrator
// turned the user off or the user has expired.
func Off(u api.User) bool { return Bool(u.Disabled) || Ended(u.Expires) }

// Expired names everything in c whose time has passed, such as "user anna".
func Expired(c Config) []string {
	var out []string
	note := func(what, name string, expires *string) {
		if Ended(expires) {
			out = append(out, what+" "+name)
		}
	}
	for _, u := range c.Users {
		note("user", u.Name, u.Expires)
	}
	for _, i := range c.Interfaces {
		for _, p := range Peers(i) {
			note("VPN device", p.Name+" on "+i.Name, p.Expires)
		}
		for _, cl := range Clients(i) {
			note("VPN device", cl.Name+" on "+i.Name, cl.Expires)
		}
		for _, cl := range OpenvpnClients(i) {
			note("VPN device", cl.Name+" on "+i.Name, cl.Expires)
		}
	}
	for _, a := range NetworkAccounts(c) {
		note("network account", a.Name, a.Expires)
	}
	return out
}

func (v *checker) end(expires *string, path []string) {
	if _, err := time.Parse(time.RFC3339, Str(expires)); err != nil && Str(expires) != "" {
		v.add(path, "%q is not a time, such as 2027-12-31T00:00:00Z", *expires)
	}
}
