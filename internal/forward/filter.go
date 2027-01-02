package forward

import (
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
)

// sites reports whether an entry of the list is about a page. An entry is a
// name with everything below it, and can have the beginning of a path. A star
// in place of the name means all sites.
func blockedSite(list []string, host, where string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if where != "" {
		end := strings.HasSuffix(where, "/")
		if where = path.Clean("/" + where); end && where != "/" {
			where += "/"
		}
	}
	return slices.ContainsFunc(list, func(e string) bool {
		name, start, page := strings.Cut(e, "/")
		name = strings.ToLower(name)
		if name != "*" && host != name && !strings.HasSuffix(host, "."+name) {
			return false
		}
		// Of an encrypted connection, only the name is known.
		return !page || start == "" || where != "" && strings.HasPrefix(where, "/"+start)
	})
}

// blockedFile returns the ending of a name if files with that are not allowed.
func blockedFile(list []string, name string) string {
	end := strings.ToLower(strings.TrimPrefix(path.Ext(strings.TrimRight(name, ". ")), "."))
	if end != "" && slices.Contains(list, end) {
		return end
	}
	return ""
}

// blockedDownload looks at the name that the server gives the file.
func blockedDownload(list []string, h http.Header) string {
	for _, v := range h.Values("Content-Disposition") {
		if _, more, err := mime.ParseMediaType(v); err == nil {
			if end := blockedFile(list, more["filename"]); end != "" {
				return end
			}
		}
	}
	return ""
}

const whySite = "the proxy does not let anybody go to this site"

func whyFile(end string) string { return "the proxy does not fetch files of the type " + end }

// filter refuses what the settings do not allow.
func (p *Proxy) filter(c client, u *url.URL) error {
	s := p.settings.Load()
	what := u.Scheme + "://" + u.Host + u.Path
	if blockedSite(s.Sites, u.Hostname(), "/"+strings.TrimPrefix(u.Path, "/")) {
		return p.refuse(c, what, whySite)
	}
	if end := blockedFile(s.Files, u.Path); end != "" {
		return p.refuse(c, what, whyFile(end))
	}
	app := "web"
	if u.Scheme == "ftp" {
		app = "ftp"
	}
	if why := p.refusedHost(u.Hostname(), app, true); why != "" {
		return p.refuse(c, what, why)
	}
	return nil
}

// filterHost is for connections of which only the name is known. app is what they
// are for, if that is clear.
func (p *Proxy) filterHost(c client, host, app string) error {
	if blockedSite(p.settings.Load().Sites, host, "") {
		return p.refuse(c, host, whySite)
	}
	if why := p.refusedHost(host, app, app != ""); why != "" {
		return p.refuse(c, host, why)
	}
	return nil
}
