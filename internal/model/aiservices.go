package model

import (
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

// PolicyAi returns what p does with requests to AI services, or nothing.
func PolicyAi(c Config, p api.Policy) api.PolicyAi {
	if _, on := AiGateway(c); !on || p.Ai == nil || !rewrites(c, p) {
		return ""
	}
	return *p.Ai
}

func rewrites(c Config, p api.Policy) bool {
	return c.Decryption != nil && Bool(c.Decryption.Enabled) && !Bool(p.Disabled) && p.Action == api.PolicyActionAllow && p.To != Firewall
}

// PolicyRewrites reports whether the proxy has to change requests of p, for
// which it opens connections to some hosts whatever tls says.
func PolicyRewrites(c Config, p api.Policy) bool {
	return PolicyAi(c, p) != "" || PolicyTenants(c, p) != ""
}

// aiPolicies checks the policies whose requests are changed on their way.
func (v *checker) aiPolicies() {
	_, gateway := AiGateway(v.c)
	inVrf := v.vrfZones()
	for _, p := range v.c.Policies {
		if Bool(p.Disabled) || p.Ai == nil || *p.Ai == "" {
			continue
		}
		where := at("policies", p.Name, "ai")
		if !p.Ai.Valid() {
			v.add(where, "Choose gateway or gateway-only")
		} else if v.canRewrite(p, inVrf, where) && !gateway {
			v.add(where, "Turn on the AI gateway first")
		}
	}
}

// canRewrite reports whether the firewall can change requests of p, and says why not.
func (v *checker) canRewrite(p api.Policy, inVrf map[string]bool, where []string) bool {
	switch {
	case p.Action != api.PolicyActionAllow:
		v.add(where, "Only a policy that allows traffic can do this")
	case p.To == Firewall:
		v.add(where, "This is for traffic to the internet, not to the firewall itself")
	case inVrf[p.From] || inVrf[p.To]:
		v.add(where, "Zones with interfaces in a VRF cannot do this yet")
	case v.c.Decryption == nil || !Bool(v.c.Decryption.Enabled):
		v.add(where, "Turn on SSL inspection first (decryption enabled), because the firewall has to open these connections")
	default:
		return true
	}
	return false
}

func (v *checker) vrfZones() map[string]bool {
	vrfOf, out := VrfOf(v.c), map[string]bool{}
	for _, z := range v.c.Zones {
		out[z.Name] = slices.ContainsFunc(z.Interfaces, func(i string) bool { return vrfOf[i] != "" })
	}
	return out
}
