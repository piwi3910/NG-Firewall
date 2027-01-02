package model

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/feeds"
)

var keyHeaderRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// notKeyHeaders would change more than who asks.
var notKeyHeaders = []string{"host", "content-length", "content-type", "transfer-encoding", "connection", "accept", "accept-encoding", "cookie"}

func sendable(s string) bool {
	return len(s) <= 1000 && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

// feed checks a ready-made list, and the account and key of any feed.
func (v *checker) feed(a api.Address) {
	p := func(f string) []string { return at("addresses", a.Name, f) }
	link, user, key, header := Str(a.Url), Str(a.Username), Str(a.Key), Str(a.KeyHeader)
	if !sendable(key) {
		v.add(p("key"), "The key has characters that no key has")
	}
	if !sendable(user) || strings.Contains(user, ":") {
		v.add(p("username"), "The name has characters that cannot be sent")
	}
	if (key != "" || user != "") && link != "" {
		if u, err := url.Parse(link); err == nil && u.Scheme != "https" {
			v.add(p("url"), "Use https, so nobody on the way can read the key")
		}
	}
	if a.Catalog == nil || *a.Catalog == "" {
		if a.Format != nil && *a.Format != "" && !a.Format.Valid() {
			v.add(p("format"), "Choose list, taxii or misp")
		}
		if a.Format != nil && *a.Format == api.AddressFormatMisp {
			if key == "" {
				v.add(p("key"), "MISP needs the key of an account")
			}
			if header != "" || user != "" {
				v.add(p("keyHeader"), "MISP only takes a key, always in the same header")
			}
		}
		if header != "" && (!keyHeaderRE.MatchString(header) || slices.Contains(notKeyHeaders, strings.ToLower(header))) {
			v.add(p("keyHeader"), "%q is not a header for a key", header)
		}
		if header != "" && user != "" {
			v.add(p("keyHeader"), "Use either a user name or a header")
		}
		return
	}
	f, ok := feeds.Find(string(*a.Catalog))
	if !ok {
		v.add(p("catalog"), "There is no ready-made list %q", *a.Catalog)
		return
	}
	if a.Format != nil && *a.Format != "" || header != "" {
		v.add(p("format"), "A ready-made list has its own format and header")
	}
	for _, x := range []struct {
		what         api.ThreatFeedNeeds
		field, value string
		ask, no      string
	}{
		{api.ThreatFeedNeedsKey, "key", key, "%s needs your key, from " + Str(f.KeyPage), "%s needs no key"},
		{api.ThreatFeedNeedsUsername, "username", user, "%s needs the user name of your integration", "%s needs no user name"},
		{api.ThreatFeedNeedsUrl, "url", link, "%s needs the https address of your integration", "Use either a ready-made list or a URL. %s has its own"},
	} {
		if f.Asks(x.what) && x.value == "" {
			v.add(p(x.field), x.ask, f.Title)
		} else if !f.Asks(x.what) && x.value != "" {
			v.add(p(x.field), x.no, f.Title)
		}
	}
	if link != "" && f.Asks(api.ThreatFeedNeedsUrl) {
		if u, err := url.Parse(link); err != nil || u.Host == "" {
			v.add(p("url"), "Enter an https address")
		}
	}
}
