package model

import (
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// HostHeaders are headers that tell a service which accounts it may accept.
type HostHeaders struct {
	Service api.TenantServiceName `json:"service"`
	// Hosts get them, with all names below. Exact is for a service where names
	// below have to stay closed.
	Hosts []string `json:"hosts"`
	Exact bool     `json:"exact,omitempty"`
	// Set has the headers. Whatever a client sends under these names goes.
	Set map[string]string `json:"set"`
	// Bypass is the label of connections from those who are left out, counted from
	// 1. Zero means nobody.
	Bypass int `json:"bypass,omitempty"`
}

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	openaiRE = regexp.MustCompile(`^org-[A-Za-z0-9_-]{1,100}$`)
	slackRE  = regexp.MustCompile(`^[TE][A-Z0-9]{2,30}$`)
	cursorRE = regexp.MustCompile(`^(org|team):[1-9][0-9]{0,18}$`)
	// What a maker calls an ID without saying how it looks.
	tenantRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
	policyRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}:[A-Za-z0-9-]{1,64}$`)
	notionRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-?([0-9a-fA-F]{4}-?){3}[0-9a-fA-F]{12}$`)
	// The IDs of Dropbox teams that its API gives out have a colon.
	dropboxRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_-]{0,99}$`)
)

// tenantService is a service that refuses accounts of others when a header says so.
type tenantService struct {
	headers func(s api.TenantService) []HostHeaders
	good    func(string) bool
	help    string
	most    int // tenants that it takes, or zero
}

func domain(x string) bool { return HostName(x) && strings.Contains(x, ".") }

// listed is for a service that wants the tenants in one header.
func listed(name string, hosts ...string) func(api.TenantService) []HostHeaders {
	return func(s api.TenantService) []HostHeaders {
		return []HostHeaders{{Hosts: hosts, Set: map[string]string{name: strings.Join(List(s.Tenants), ",")}}}
	}
}

// exactly is listed for a service where names below have to stay closed.
func exactly(name string, hosts ...string) func(api.TenantService) []HostHeaders {
	return func(s api.TenantService) []HostHeaders {
		h := listed(name, hosts...)(s)
		h[0].Exact = true
		return h
	}
}

// Where each service describes what it wants:
//
//   - https://knowledge.workspace.google.com/admin/security/block-access-to-consumer-accounts
//   - https://learn.microsoft.com/entra/identity/enterprise-apps/tenant-restrictions
//   - https://learn.microsoft.com/entra/external-id/tenant-restrictions-v2
//   - https://help.openai.com/en/articles/20001323
//   - https://developers.openai.com/api/docs/guides/organization-blocking
//   - https://support.claude.com/en/articles/13198485
//   - https://cursor.com/docs/enterprise/tenancy-restriction
//   - https://docs.github.com/en/enterprise-cloud@latest/admin/configuring-settings/hardening-security-for-your-enterprise/restricting-access-to-githubcom-using-a-corporate-proxy
//   - https://slack.com/help/articles/360024821873
//   - https://support.atlassian.com/security-and-access-policies/docs/manage-access-to-external-sites/
//   - https://www.notion.com/help/network-control
//   - https://help.webex.com/article/m0jby2
//   - https://help.dropbox.com/security/network-control, and for the header
//     https://learn.microsoft.com/entra/global-secure-access/how-to-configure-custom-headers
var tenantServices = map[api.TenantServiceName]tenantService{
	// The other names have the same certificate as google.com, and browsers use
	// one connection for all of them.
	"google": {headers: listed("X-Googapps-Allowed-Domains", "google.com", "googleusercontent.com", "gmail.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com", "ggpht.com"),
		good: func(x string) bool { return domain(x) || x == "visitor_accounts" }, help: "Enter the domain of your accounts, such as example.com"},
	"microsoft": {headers: microsoft, good: func(x string) bool { return uuidRE.MatchString(x) || domain(x) },
		help: "Enter a domain of your tenant or its directory ID, such as example.com"},
	"microsoft-v2": {headers: exactly("Sec-Restrict-Tenant-Access-Policy", "login.microsoftonline.com", "login.microsoft.com", "login.windows.net", "login.live.com", "login-us.microsoftonline.com",
		"logincert.microsoftonline.com", "loginex.microsoftonline.com", "login.microsoftonline-p.com", "nexus.microsoftonline-p.com", "clientconfig.microsoftonline-p.net", "sts.windows.net",
		"accounts.accesscontrol.windows.net", "autologon.microsoftazuread-sso.com"),
		good: func(x string) bool {
			tenant, policy, ok := strings.Cut(x, ":")
			return ok && uuidRE.MatchString(tenant) && uuidRE.MatchString(policy)
		}, most: 1, help: "Enter the ID of your tenant and that of its policy, as ID:ID"},
	"chatgpt": {headers: listed("Chatgpt-Allowed-Workspace-Id", "chatgpt.com"), good: uuidRE.MatchString, help: "Enter the ID of a workspace, such as 3f2504e0-4f89-41d3-9a0c-0305e82c3301"},
	"openai":  {headers: listed("Openai-Allowed-Organization-Ids", "api.openai.com"), good: openaiRE.MatchString, help: "Enter the ID of an organization, such as org-abc123"},
	"claude": {headers: listed("Anthropic-Allowed-Org-Ids", "claude.ai", "claude.com", "anthropic.com"), good: uuidRE.MatchString,
		help: "Enter the ID of an organization, such as 3f2504e0-4f89-41d3-9a0c-0305e82c3301"},
	"cursor": {headers: cursor, good: cursorRE.MatchString, most: 32, help: "Enter the number of an organization or a team, such as org:1001 or team:70"},
	"github": {headers: listed("Sec-Github-Allowed-Enterprise", "github.com", "githubcopilot.com"), good: tenantRE.MatchString, most: 20, help: "Enter the ID of an enterprise"},
	"slack": {headers: func(s api.TenantService) []HostHeaders {
		h := listed("X-Slack-Allowed-Workspaces", "slack.com")(s)
		h[0].Set["X-Slack-Allowed-Workspaces-Requester"] = List(s.Tenants)[0]
		return h
	}, good: slackRE.MatchString, help: "Enter the ID of a workspace, which starts with T, or of an organization, which starts with E"},
	"atlassian": {headers: listed("Atl-Tenant-Restriction-Policy", "atlassian.net", "atlassian.com", "jira.com"), good: policyRE.MatchString, most: 1,
		help: "Enter the ID of your organization and that of its policy, as ID:ID"},
	"notion": {headers: listed("X-Notion-Allowed-Workspaces", "notion.com", "notion.so"), good: notionRE.MatchString, help: "Enter the ID of a workspace, such as 3f2504e0-4f89-41d3-9a0c-0305e82c3301"},
	"webex": {headers: exactly("Ciscospark-Allowed-Domains", "idbroker.webex.com", "idbroker-secondary.webex.com", "idbroker-b-us.webex.com", "idbroker-eu.webex.com", "idbroker-ca.webex.com", "atlas-a.wbx2.com"),
		good: domain, help: "Enter the domain of your accounts, such as example.com"},
	"dropbox": {headers: listed("X-Dropbox-Allowed-Team-Ids", "dropbox.com"), good: dropboxRE.MatchString, help: "Enter the ID of your team from the admin console"},
}

func microsoft(s api.TenantService) []HostHeaders {
	h := exactly("Restrict-Access-To-Tenants", "login.microsoftonline.com", "login.microsoft.com", "login.windows.net")(s)
	if d := Str(s.Directory); d != "" {
		h[0].Set["Restrict-Access-Context"] = d
	}
	return append(h, HostHeaders{Hosts: []string{"login.live.com"}, Exact: true, Set: map[string]string{"Sec-Restrict-Tenant-Access-Policy": "restrict-msa"}})
}

func cursor(s api.TenantService) []HostHeaders {
	ids := map[string][]string{}
	for _, t := range List(s.Tenants) {
		kind, id, _ := strings.Cut(t, ":")
		ids[kind] = append(ids[kind], id)
	}
	var parts []string
	for _, k := range []string{"org", "team"} {
		if len(ids[k]) > 0 {
			parts = append(parts, k+"s="+strings.Join(ids[k], ","))
		}
	}
	return []HostHeaders{{Hosts: []string{"api2.cursor.sh", "cursor.com"}, Set: map[string]string{"X-Cursor-Allowed-Tenants": "v1." + strings.Join(parts, ";")}}}
}

// TenantHeaders says what to add to requests to s, or nothing while it is off or
// has no tenants.
func TenantHeaders(s api.TenantService) []HostHeaders {
	k, ok := tenantServices[s.Service]
	if !ok || Bool(s.Disabled) || len(List(s.Tenants)) == 0 {
		return nil
	}
	h := k.headers(s)
	for i := range h {
		h[i].Service = s.Service
	}
	return h
}

// TenantNamed finds a tenant restriction.
func TenantNamed(c Config, name string) (api.TenantRestriction, bool) {
	l := List(c.TenantRestrictions)
	i := slices.IndexFunc(l, func(t api.TenantRestriction) bool { return t.Name == name })
	if name == "" || i < 0 {
		return api.TenantRestriction{}, false
	}
	return l[i], true
}

// restricts returns name if there is something in the tenant restriction with that name.
func restricts(c Config, name *string) string {
	t, _ := TenantNamed(c, Str(name))
	if slices.ContainsFunc(List(t.Services), func(s api.TenantService) bool { return TenantHeaders(s) != nil }) {
		return t.Name
	}
	return ""
}

// PolicyTenants names the tenant restriction of p, or nothing when it has none that
// does something.
func PolicyTenants(c Config, p api.Policy) string {
	if !rewrites(c, p) {
		return ""
	}
	return restricts(c, p.TenantRestriction)
}

// ProxyTenants names the tenant restriction for connections through the proxy for
// devices, if there is one that does something.
func ProxyTenants(c Config) string {
	if p, on := ProxyServer(c); on && c.Decryption != nil && Bool(c.Decryption.Enabled) {
		return restricts(c, p.TenantRestriction)
	}
	return ""
}

// OnlyProxied reports whether connections of p have to be opened when they come
// through the proxy for devices, because that has a tenant restriction, and p does not.
func OnlyProxied(c Config, p api.Policy) bool {
	return ProxyTenants(c) != "" && rewrites(c, p) && PolicyTenants(c, p) == "" && PolicyTls(c, p) != api.PolicyTlsOwnServers &&
		slices.ContainsFunc(ProxyZones(c), func(z api.Zone) bool { return z.Name == p.From })
}

// TenantsInUse lists the tenant restrictions that a policy or the proxy applies.
func TenantsInUse(c Config) []api.TenantRestriction {
	used := map[string]bool{}
	for _, p := range c.Policies {
		used[PolicyTenants(c, p)] = true
		if OnlyProxied(c, p) {
			used[ProxyTenants(c)] = true
		}
	}
	var out []api.TenantRestriction
	for _, t := range List(c.TenantRestrictions) {
		if used[t.Name] {
			out = append(out, t)
		}
	}
	return out
}

// Bypass is who a service is not restricted for.
type Bypass struct {
	// Name stands for a policy with these users. No policy has two dots in its name.
	Name           string
	Users, Sources *[]string
}

// Bypasses lists who is left out from the tenant restrictions in use. Their
// connections get a label, in this order after those of the policies.
func Bypasses(c Config) []Bypass {
	var out []Bypass
	for _, t := range TenantsInUse(c) {
		for _, s := range List(t.Services) {
			if TenantHeaders(s) != nil && len(List(s.BypassUsers))+len(List(s.BypassSources)) > 0 {
				out = append(out, Bypass{BypassName(t.Name, s.Service), s.BypassUsers, s.BypassSources})
			}
		}
	}
	return out
}

// BypassName is the name of who is left out from one service.
func BypassName(restriction string, s api.TenantServiceName) string {
	return "tenant." + restriction + "." + string(s)
}

// ExtraLabels gives numbers to what else the decrypting proxy has to know of a
// connection, besides the policies: who is left out from which service, by the
// name of the bypass, and ProxiedLabel for what comes through the proxy for devices.
func ExtraLabels(c Config) map[string]int {
	n, out := len(DecryptLabels(c)), map[string]int{}
	for _, b := range Bypasses(c) {
		out[b.Name] = n + len(out)
	}
	if slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return OnlyProxied(c, p) }) {
		out[ProxiedLabel] = n + len(out)
	}
	return out
}

// ProxiedLabel is in ExtraLabels.
const ProxiedLabel = "proxied"

func (v *checker) tenantRestrictions() {
	list := List(v.c.TenantRestrictions)
	known := keys(v, "tenantRestrictions", list, func(t api.TenantRestriction) string { return t.Name }, nameRE, nameRule)
	people := map[string]bool{}
	for _, u := range v.c.Users {
		people[u.Name] = true
	}
	for _, g := range v.c.Groups {
		people[g.Name] = true
	}
	addresses := byName(v.c.Addresses, func(a api.Address) string { return a.Name })
	for _, t := range list {
		on := map[api.TenantServiceName]bool{}
		for _, s := range List(t.Services) {
			where := func(f string) []string { return at("tenantRestrictions", t.Name, "services", string(s.Service), f) }
			k, ok := tenantServices[s.Service]
			if !ok {
				v.add(where("service"), "There is no service named %q", s.Service)
				continue
			}
			if _, twice := on[s.Service]; twice {
				v.add(where("service"), "%s is listed twice", s.Service)
			}
			on[s.Service] = !Bool(s.Disabled)
			for _, x := range List(s.Tenants) {
				if !k.good(x) {
					v.add(where("tenants"), "%q cannot be right. %s", x, k.help)
				}
			}
			switch n := len(List(s.Tenants)); {
			case n == 0 && !Bool(s.Disabled):
				v.add(where("tenants"), "%s. Or turn this service off", k.help)
			case k.most == 1 && n > 1:
				v.add(where("tenants"), "%s takes only one", s.Service)
			case k.most > 0 && n > k.most:
				v.add(where("tenants"), "%s takes at most %d", s.Service, k.most)
			}
			if d := Str(s.Directory); d != "" && s.Service != "microsoft" {
				v.add(where("directory"), "Only microsoft has this")
			} else if d != "" && !uuidRE.MatchString(d) {
				v.add(where("directory"), "Enter the directory ID of your tenant, such as 3f2504e0-4f89-41d3-9a0c-0305e82c3301")
			}
			for _, n := range List(s.BypassUsers) {
				if !people[n] {
					v.add(where("bypassUsers"), "There is no user or group named %q", n)
				}
			}
			refs(v, addresses, "address object", List(s.BypassSources), where("bypassSources"))
		}
		if on["microsoft"] && on["microsoft-v2"] {
			v.add(at("tenantRestrictions", t.Name, "services", "microsoft-v2", "service"), "Microsoft takes either microsoft or microsoft-v2. Turn one of them off")
		}
	}
	works := func(name string, where []string) {
		ref(v, known, "tenant restriction", name, where)
		if t, ok := known[name]; ok && len(List(t.Services)) == 0 {
			v.add(where, "%s has no services yet. Add one, such as: set tenant-restriction %s service google tenant example.com", name, name)
		}
	}
	inVrf := v.vrfZones()
	for _, p := range v.c.Policies {
		if n := Str(p.TenantRestriction); n != "" {
			where := at("policies", p.Name, "tenantRestriction")
			works(n, where)
			if !Bool(p.Disabled) {
				v.canRewrite(p, inVrf, where)
			}
		}
	}
	if x := v.c.Proxy; x != nil && Str(x.TenantRestriction) != "" {
		where := at("proxy", "tenantRestriction")
		works(*x.TenantRestriction, where)
		if Bool(x.Enabled) && (v.c.Decryption == nil || !Bool(v.c.Decryption.Enabled)) {
			v.add(where, "Turn on SSL inspection first (decryption enabled), because the firewall has to open these connections")
		}
	}
}

// earlierTenants is the name of what was company-accounts.
const earlierTenants = "company"

// convertTenants makes a tenant restriction of company-accounts, which was one
// list for all policies.
func convertTenants(c *Config) {
	if a := c.CompanyAccounts; a != nil {
		t := api.TenantRestriction{Name: earlierTenants}
		var services []api.TenantService
		for _, x := range []struct {
			service api.TenantServiceName
			tenants *[]string
		}{{"google", a.Google}, {"microsoft", a.Microsoft}, {"chatgpt", a.Chatgpt}, {"openai", a.Openai}, {"claude", a.Claude}, {"slack", a.Slack}} {
			if len(List(x.tenants)) == 0 {
				continue
			}
			s := api.TenantService{Service: x.service, Tenants: x.tenants}
			if x.service == "microsoft" {
				s.Directory = a.MicrosoftDirectory
			}
			services = append(services, s)
		}
		if _, ok := TenantNamed(*c, t.Name); !ok && len(services) > 0 {
			t.Services = &services
			c.TenantRestrictions = Ptr(append(slices.Clone(List(c.TenantRestrictions)), t))
		}
		c.CompanyAccounts = nil
	}
	policies := func(l []api.Policy) []api.Policy {
		if !slices.ContainsFunc(l, func(p api.Policy) bool { return p.CompanyAccounts != nil }) {
			return l
		}
		l = slices.Clone(l) // it can belong to others
		for i := range l {
			if Bool(l[i].CompanyAccounts) && l[i].TenantRestriction == nil {
				l[i].TenantRestriction = Ptr(earlierTenants)
			}
			l[i].CompanyAccounts = nil
		}
		return l
	}
	c.Policies = policies(c.Policies)
	if c.RuleSets != nil {
		c.RuleSets = Ptr(slices.Clone(*c.RuleSets))
		for i := range *c.RuleSets {
			s := &(*c.RuleSets)[i]
			s.Policies = policies(s.Policies)
		}
	}
}

// TenantHosts lists the hosts whose connections are opened to restrict a service.
func TenantHosts(s api.TenantServiceName) []string {
	var out []string
	if k, ok := tenantServices[s]; ok {
		for _, h := range k.headers(api.TenantService{Service: s, Tenants: &[]string{""}}) {
			out = append(out, h.Hosts...)
		}
	}
	return out
}
