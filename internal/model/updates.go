package model

import "net/url"

// updates checks where new software comes from.
func (v *checker) updates() {
	if v.c.Updates == nil || Str(v.c.Updates.Url) == "" {
		return
	}
	if u, err := url.Parse(*v.c.Updates.Url); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		v.add(at("updates", "url"), "Enter a web address that starts with https://")
	}
}
