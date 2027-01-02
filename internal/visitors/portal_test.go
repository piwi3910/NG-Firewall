package visitors

import (
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
)

// away is where the test server would be, because the portal never goes to the
// machine it runs on.
const away = "192.0.2.10"

// portal puts the test server on a portal, and the policy wiki as well.
func portal(c *model.Config) {
	zone := c.Zones[0].Name
	x := (*c.ServerPools)[0].Servers[0]
	(*c.Certificates)[0].Domains = append((*c.Certificates)[0].Domains, "vpn.example.com", "*.vpn.example.com")
	c.Portal = &api.Portal{Enabled: model.Ptr(true), HostName: model.Ptr("vpn.example.com"), Certificate: model.Ptr("web"), From: &[]string{zone}}
	c.PortalApps = &[]api.PortalApp{{Name: "nas", Address: away, Port: &x.Port, Users: &[]string{"family"}}, {Name: "cams", Address: away, Port: &x.Port, Users: &[]string{"bert"}}}
	for i := range c.Policies {
		if c.Policies[i].Name == "wiki" {
			c.Policies[i].SignIn.Portal = model.Ptr(true)
		}
	}
}

func (b *browser) form(address, form string) (int, string, string) {
	b.f.t.Helper()
	return b.do("POST", address, form, "Origin", "https://vpn.example.com", "Sec-Fetch-Site", "same-origin")
}

var key = regexp.MustCompile(`break-all">([A-Z2-7]+)<`)

func TestPortalSignIn(t *testing.T) {
	f := open(t, "", portal)
	b := f.browser()
	_, at, page := b.get("https://nas.vpn.example.com/deep?q=1")
	if !strings.HasPrefix(at, "https://vpn.example.com/.ngfw/sign-in?") || !strings.Contains(page, "Sign in to nas.vpn.example.com") {
		t.Fatal(at, page)
	}
	// A password alone opens nothing, neither now nor with the next request.
	status, _, page := b.signIn(at, page, "anna", password)
	m := key.FindStringSubmatch(page)
	if status != 200 || m == nil || !strings.Contains(page, `src="data:image/png;base64,`) || len(f.m.Status()) != 0 {
		t.Fatal(status, page)
	}
	if _, _, body := b.get("https://nas.vpn.example.com/"); strings.Contains(body, "path=") {
		t.Fatal("in without a second factor:", body)
	}
	if status, _, body := b.form("https://vpn.example.com/.ngfw/second-factor", "code=000000"); status != 422 || !strings.Contains(body, "not correct") || !strings.Contains(body, m[1]) {
		t.Fatal(status, body)
	}
	if status, _, _ := f.browser().form("https://vpn.example.com/.ngfw/second-factor", "code="+passwd.Code(m[1], time.Now())); status != 200 || len(f.m.Status()) != 0 {
		t.Fatal("somebody else finished it:", status)
	}
	status, _, body := b.form("https://vpn.example.com/.ngfw/second-factor", "code="+passwd.Code(m[1], time.Now()))
	link := regexp.MustCompile(`href="(/.ngfw/sign-in\?[^"]+)"`).FindStringSubmatch(body)
	if status != 200 || !strings.Contains(body, "recovery codes") || link == nil {
		t.Fatal(status, body)
	}
	if list, err := os.ReadFile(f.m.file); err != nil || !strings.Contains(string(list), "anna") {
		t.Errorf("the proxy does not know about the sign-in yet: %v %q", err, list)
	}
	if _, at, body = b.get("https://vpn.example.com" + strings.ReplaceAll(link[1], "&amp;", "&")); at != "https://nas.vpn.example.com/deep?q=1" || !strings.Contains(body, "user=anna") || !strings.HasSuffix(body, "cookie=") {
		t.Fatal(at, body, b.trail)
	}
	// One sign-in counts for what is on the portal and nothing else, and only for those who may.
	if _, _, body = b.get("https://wiki.example.com/x"); !strings.Contains(body, "user=anna") {
		t.Error("the policy that is on the portal:", body)
	}
	if _, at, body = b.get("https://photos.example.com/x"); strings.Contains(body, "user=") || !strings.HasPrefix(at, "https://photos.example.com/.ngfw/") {
		t.Error("a policy that is not:", at, body)
	}
	if status, _, body = b.get("https://cams.vpn.example.com/"); status != 403 || strings.Contains(body, "path=") {
		t.Error("an app of somebody else:", status, body)
	}
	if p, _ := f.m.Portal(); len(p) != 1 || p[0].User != "anna" {
		t.Errorf("on the portal: %+v", p)
	}

	// A new password signs the other browsers out, not this one.
	if status, _, body = b.get("https://vpn.example.com/.ngfw/account"); status != 200 || !strings.Contains(body, "Current password") {
		t.Fatal(status, body)
	}
	if status, _, body = b.form("https://vpn.example.com/.ngfw/account", "old=wrong&new=another+long+pw&again=another+long+pw"); status != 422 {
		t.Error(status, body)
	}
	if status, _, body = b.form("https://vpn.example.com/.ngfw/account", "old=long+enough+pw&new=another+long+pw&again=another+long+pw"); status != 200 || !strings.Contains(body, "is changed") {
		t.Fatal(status, body)
	}
	if p, _ := f.m.Portal(); len(p) != 1 {
		t.Errorf("on the portal: %+v", p)
	}

	// With a second factor the code is always asked for, and is never set up again.
	other := f.browser()
	_, at, page = other.get("https://nas.vpn.example.com/")
	if _, _, body = other.signIn(at, page, "anna", "another long pw"); !strings.Contains(body, "Code from your") || key.MatchString(body) {
		t.Error(body)
	}

	// A right that is taken away ends it at once.
	c := f.e.View()
	c.Groups[0].Access = &[]api.Access{api.AccessVpn}
	f.m.Running(model.Effective(c))
	f.until("anna to be out", func() bool {
		status, _, body := b.get("https://nas.vpn.example.com/")
		return status == 403 && !strings.Contains(body, "path=")
	})
	if !slices.Contains(f.journal, "anna 127.0.0.1 nas.vpn.example.com true") {
		t.Errorf("journal: %q", f.journal)
	}
}

func TestPortalKeepsServersToTheirName(t *testing.T) {
	f := open(t, "", portal, func(c *model.Config) { c.Portal.WithoutTwoFactor = model.Ptr(true) })
	b := f.browser()
	_, at, page := b.get("https://nas.vpn.example.com/move?to=" + "http://192.0.2.10:81/login%3Fa=1")
	if status, at, body := b.signIn(at, page, "anna", password); status != http.StatusOK || at != "https://nas.vpn.example.com/login?a=1" {
		t.Error(status, at, body)
	}
}

func TestPortalIsNotForEveryone(t *testing.T) {
	f := open(t, "", portal, func(c *model.Config) { c.Groups[0].Access = &[]api.Access{api.AccessVpn} })
	b := f.browser()
	_, at, page := b.get("https://vpn.example.com/")
	// Somebody who may open nothing is not asked to set up a second factor.
	if status, _, body := b.signIn(at, page, "anna", password); status != http.StatusUnprocessableEntity || !strings.Contains(body, "Nothing here is for you") || strings.Contains(body, "second-factor") {
		t.Error(status, body)
	}
}
