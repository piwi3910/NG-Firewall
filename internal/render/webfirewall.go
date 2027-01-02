package render

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
)

const (
	WebFirewallUnit   = "kvguard-webfirewall.service"
	WebFirewallFile   = GeneratedDir + "/webfirewall.json"
	WebFirewallSocket = "/run/kvguard-webfirewall/control.sock"

	inspectBackend = "inspect"
)

// webFirewall runs the inspection while a published service uses it. The
// proxy calls this, so that the inspection starts first.
func webFirewall(r *Rendered, c model.Config) {
	services := model.Protected(c)
	if len(services) == 0 {
		return
	}
	s := webfirewall.Settings{Listen: fmt.Sprintf("127.0.0.1:%d", model.WebFirewallPort), Next: fmt.Sprintf("127.0.0.1:%d", model.WebFirewallAfter)}
	for _, x := range services {
		p := x.Protection
		w := webfirewall.Service{Name: x.Name, Mode: *p.Mode, Level: 1, Apps: model.List(p.Apps), Exceptions: slices.Clone(model.List(p.Exceptions))}
		for i := range w.Exceptions {
			w.Exceptions[i].Uuid = nil
		}
		if l := model.WebsiteOf(c, x).Limits; l != nil {
			w.Files = model.Extensions(c, model.List(l.BlockFileTypes))
		}
		if p.Level != nil {
			w.Level = *p.Level
		}
		s.Services = append(s.Services, w)
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	r.Files[WebFirewallFile] = File{Content: string(b) + "\n", Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: WebFirewallUnit, Files: []string{WebFirewallFile}, Reload: true})
}

// inspection sends requests for protected services through the web application
// firewall, and takes them back afterwards.
func (h *proxyConf) inspection() {
	services := model.Protected(h.c)
	if len(services) == 0 {
		return
	}
	h.line("\nbackend %s\n    mode http\n    option redispatch 1", inspectBackend)
	h.line("    server firewall 127.0.0.1:%d check inter 1s fall 1 rise 1 observe layer4 error-limit 1 on-error mark-down", model.WebFirewallPort)
	if w := h.c.WebFirewall; w == nil || w.OnFailure == nil || *w.OnFailure != api.WebFirewallOnFailureDeny {
		h.line("    server without 127.0.0.1:%d backup", model.WebFirewallAfter)
	}
	h.line("\nfrontend inspected\n    mode http\n    bind 127.0.0.1:%d\n    no log", model.WebFirewallAfter)
	h.line("    http-request set-src req.hdr(%s)", webfirewall.HeaderSource)
	h.line("    http-request set-var(txn.svc) req.hdr(%s)", webfirewall.HeaderService)
	h.line("    http-request deny status 404 if !{ var(txn.svc) -m str %s }", names(services))
	h.line("    http-request del-header %s\n    http-request del-header %s", webfirewall.HeaderSource, webfirewall.HeaderService)
	h.inspectedRoute(services)
	h.line("    use_backend %s%%[var(txn.svc)]", ProxyBackend)
}

func names(services []api.PublishedService) string {
	var out []string
	for _, s := range services {
		out = append(out, s.Name)
	}
	return strings.Join(out, " ")
}

// inspect prepares the requests of a listener for protected services, and returns
// the condition for sending them there.
func (h *proxyConf) inspect(services []api.PublishedService) (cond string) {
	var on []api.PublishedService
	for _, s := range services {
		if model.Protects(s) {
			on = append(on, s)
		}
	}
	if len(on) == 0 {
		return ""
	}
	cond = fmt.Sprintf("if { var(txn.svc) -m str %s }", names(on))
	h.line("    http-request set-header %s %%[var(txn.svc)] %s", webfirewall.HeaderService, cond)
	h.line("    http-request set-header %s %%[src] %s", webfirewall.HeaderSource, cond)
	if len(h.routeBackends(model.Protected(h.c))) > 0 {
		h.line("    http-request del-header %s", webfirewall.HeaderRoute)
	}
	if len(h.routeBackends(on)) > 0 {
		h.line("    http-request set-header %s %%[var(txn.route)] %s { var(txn.route) -m found }", webfirewall.HeaderRoute, cond)
	}
	return cond
}
