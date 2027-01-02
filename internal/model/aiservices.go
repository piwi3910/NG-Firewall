package model

import (
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// aiServices has the hosts where programs reach AI services, and the start of
// the paths that are for programs where a website has the same name.
var aiServices = map[string]string{
	"api.anthropic.com":                 "/",
	"api.openai.com":                    "/",
	"eu.api.openai.com":                 "/",
	"us.api.openai.com":                 "/",
	"generativelanguage.googleapis.com": "/",
	"openrouter.ai":                     "/api/v1/",
	"api.mistral.ai":                    "/",
	"api.groq.com":                      "/",
	"api.deepseek.com":                  "/",
	"api.x.ai":                          "/",
}

// AiHost reports whether programs reach an AI service at host.
func AiHost(host string) bool { return aiServices[host] != "" }

// AiRequest reports whether a request to host is one of a program to an AI
// service, which the AI gateway understands.
func AiRequest(host, path string) bool {
	p := aiServices[host]
	return p != "" && strings.HasPrefix(path, p)
}

// HostHeaders are headers that tell a service which accounts it may accept.
type HostHeaders struct {
	// Hosts get them, with all names below. Exact is for a service where names
	// below have to stay closed.
	Hosts []string `json:"hosts"`
	Exact bool     `json:"exact,omitempty"`
	// Set has the headers. Whatever a client sends under these names goes.
	Set map[string]string `json:"set"`
}

// CompanyHeaders says which headers the services want for the accounts in the
// configuration. Each service describes its own:
//
//   - https://knowledge.workspace.google.com/admin/security/block-access-to-consumer-accounts
//   - https://learn.microsoft.com/entra/identity/enterprise-apps/tenant-restrictions
//   - https://help.openai.com/en/articles/20001323
//   - https://developers.openai.com/api/docs/guides/organization-blocking
//   - https://support.claude.com/en/articles/13198485
//   - https://slack.com/help/articles/360024821873
func CompanyHeaders(c Config) []HostHeaders {
	if c.CompanyAccounts == nil {
		return nil
	}
	a := *c.CompanyAccounts
	var out []HostHeaders
	add := func(values []string, name string, exact bool, more map[string]string, hosts ...string) {
		if len(values) == 0 {
			return
		}
		h := HostHeaders{Hosts: hosts, Exact: exact, Set: map[string]string{name: strings.Join(values, ",")}}
		for k, v := range more {
			if v != "" {
				h.Set[k] = v
			}
		}
		out = append(out, h)
	}
	// The other names have the same certificate as google.com, and browsers use
	// one connection for all of them.
	add(List(a.Google), "X-Googapps-Allowed-Domains", false, nil,
		"google.com", "googleusercontent.com", "gmail.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com", "ggpht.com")
	if ms := List(a.Microsoft); len(ms) > 0 {
		add(ms, "Restrict-Access-To-Tenants", true, map[string]string{"Restrict-Access-Context": Str(a.MicrosoftDirectory)},
			"login.microsoftonline.com", "login.microsoft.com", "login.windows.net")
		add([]string{"restrict-msa"}, "Sec-Restrict-Tenant-Access-Policy", true, nil, "login.live.com")
	}
	add(List(a.Chatgpt), "Chatgpt-Allowed-Workspace-Id", false, nil, "chatgpt.com")
	add(List(a.Openai), "Openai-Allowed-Organization-Ids", false, nil, "api.openai.com")
	add(List(a.Claude), "Anthropic-Allowed-Org-Ids", false, nil, "claude.ai", "claude.com", "anthropic.com")
	if s := List(a.Slack); len(s) > 0 {
		add(s, "X-Slack-Allowed-Workspaces", false, map[string]string{"X-Slack-Allowed-Workspaces-Requester": s[0]}, "slack.com")
	}
	return out
}

// PolicyAi returns what p does with requests to AI services, or nothing.
func PolicyAi(c Config, p api.Policy) api.PolicyAi {
	if _, on := AiGateway(c); !on || p.Ai == nil || !rewrites(c, p) {
		return ""
	}
	return *p.Ai
}

// PolicyCompany reports whether p only lets accounts of the company in.
func PolicyCompany(c Config, p api.Policy) bool {
	return Bool(p.CompanyAccounts) && rewrites(c, p) && len(CompanyHeaders(c)) > 0
}

func rewrites(c Config, p api.Policy) bool {
	return c.Decryption != nil && Bool(c.Decryption.Enabled) && !Bool(p.Disabled) && p.Action == api.PolicyActionAllow && p.To != Firewall
}

// PolicyRewrites reports whether the proxy has to change requests of p, for
// which it opens connections to some hosts whatever tls says.
func PolicyRewrites(c Config, p api.Policy) bool { return PolicyAi(c, p) != "" || PolicyCompany(c, p) }

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	openaiRE = regexp.MustCompile(`^org-[A-Za-z0-9_-]{1,100}$`)
	slackRE  = regexp.MustCompile(`^[TE][A-Z0-9]{2,30}$`)
)

var accountHelp = map[string]string{
	"google":    "Enter the domain of your accounts, such as example.com",
	"microsoft": "Enter a domain of your tenant or its directory ID, such as example.com",
	"chatgpt":   "Enter the ID of a workspace, such as 3f2504e0-4f89-41d3-9a0c-0305e82c3301",
	"openai":    "Enter the ID of an organization, such as org-abc123",
	"claude":    "Enter the ID of an organization, such as 3f2504e0-4f89-41d3-9a0c-0305e82c3301",
	"slack":     "Enter the ID of a workspace, which starts with T, or of an organization, which starts with E",
}

func goodAccount(service, x string) bool {
	switch service {
	case "chatgpt", "claude":
		return uuidRE.MatchString(x)
	case "openai":
		return openaiRE.MatchString(x)
	case "slack":
		return slackRE.MatchString(x)
	case "google":
		return HostName(x) && strings.Contains(x, ".") || x == "visitor_accounts"
	}
	return uuidRE.MatchString(x) || HostName(x) && strings.Contains(x, ".")
}

func (v *checker) companyAccounts() {
	if a := v.c.CompanyAccounts; a != nil {
		for f, l := range map[string]*[]string{"google": a.Google, "microsoft": a.Microsoft, "chatgpt": a.Chatgpt, "openai": a.Openai, "claude": a.Claude, "slack": a.Slack} {
			for _, x := range List(l) {
				if !goodAccount(f, x) {
					v.add(at("companyAccounts", f), "%q cannot be right. %s", x, accountHelp[f])
				}
			}
		}
		if d := Str(a.MicrosoftDirectory); d != "" && !uuidRE.MatchString(d) {
			v.add(at("companyAccounts", "microsoftDirectory"), "Enter the directory ID of your tenant, such as 3f2504e0-4f89-41d3-9a0c-0305e82c3301")
		}
	}
	on := v.c.Decryption != nil && Bool(v.c.Decryption.Enabled)
	_, gateway := AiGateway(v.c)
	inVrf := v.vrfZones()
	for _, p := range v.c.Policies {
		ai := p.Ai != nil && *p.Ai != ""
		if Bool(p.Disabled) || !ai && !Bool(p.CompanyAccounts) {
			continue
		}
		field := "companyAccounts"
		if ai {
			field = "ai"
		}
		where := at("policies", p.Name, field)
		switch {
		case ai && !p.Ai.Valid():
			v.add(where, "Choose gateway or gateway-only")
		case p.Action != api.PolicyActionAllow:
			v.add(where, "Only a policy that allows traffic can do this")
		case p.To == Firewall:
			v.add(where, "This is for traffic to the internet, not to the firewall itself")
		case inVrf[p.From] || inVrf[p.To]:
			v.add(where, "Zones with interfaces in a VRF cannot do this yet")
		case !on:
			v.add(where, "Turn on SSL inspection first (decryption enabled), because the firewall has to open these connections")
		case ai && !gateway:
			v.add(where, "Turn on the AI gateway first")
		case Bool(p.CompanyAccounts) && len(CompanyHeaders(v.c)) == 0:
			v.add(at("policies", p.Name, "companyAccounts"), "First enter the accounts of your company (company-accounts)")
		}
	}
}

func (v *checker) vrfZones() map[string]bool {
	vrfOf, out := VrfOf(v.c), map[string]bool{}
	for _, z := range v.c.Zones {
		out[z.Name] = slices.ContainsFunc(z.Interfaces, func(i string) bool { return vrfOf[i] != "" })
	}
	return out
}
