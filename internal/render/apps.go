package render

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/classify"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

// The app of a connection is not known before its first data. Until then:
//
//  1. Policies are checked as always. When the first one that decides could
//     depend on the app, the connection waits: it is let through, and each
//     packet with data goes to the classifier.
//  2. The classifier sends the packet that tells the app through this chain
//     again, with the number of the app on it, and the policies decide.
//  3. Without a classifier, the chain "unidentified" lets the policies decide
//     as for an unknown app.
const (
	appMask    = 0x00300000 // on the connection
	appWaiting = 0x00100000
	appRefused = 0x00200000
	appAllowed = 0x00300000
	// appMaybe is on a packet that an earlier policy would refuse if it
	// belonged to one of its apps.
	appMaybe = 0x00001000
)

// AppDecided says whether the policies decided about the connection with this
// mark while they could know its app.
func AppDecided(mark uint32) bool { return mark&appMask == appAllowed }

// AppsFile has the apps of the configuration for the classifier.
const AppsFile = GeneratedDir + "/apps.json"

// WebFiltersFile has the web filters for the programs that judge connections.
const WebFiltersFile = GeneratedDir + "/web-filters.json"

// judged is on packets that a web filter decided about.
const judged = classify.Passed | classify.Blocked

var (
	appSettled  = fmt.Sprintf("ct mark and 0x%08x != { 0x%08x, 0x%08x } ", appMask, appWaiting, appRefused)
	appKnown    = fmt.Sprintf("meta mark and 0x%08x != 0 ", classify.AppMask)
	appUnknown  = fmt.Sprintf("meta mark and 0x%08x == 0 ", classify.AppMask)
	connectOnly = "tcp flags & (syn | ack) == syn "
)

// identify writes the apps and runs the classifier while a policy needs it.
func identify(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.IdentifiesApps(c) {
		return
	}
	b, _ := json.MarshalIndent(model.OwnApps(c), "", "  ")
	r.Files[AppsFile] = File{Content: string(b) + "\n", Mode: 0o644}
	b, _ = json.MarshalIndent(websites.Filters(c), "", "  ")
	r.Files[WebFiltersFile] = File{Content: string(b) + "\n", Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: "kvguard-apps.service", Files: []string{AppsFile, WebFiltersFile}, Reload: true, First: true})
}

// webFilter returns the web filter of p and its number, counted from 1.
func webFilter(c model.Config, p api.Policy) (api.WebFilter, int) {
	for i, f := range model.List(c.WebFilters) {
		if f.Name == model.Str(p.WebFilter) {
			return f, i + 1
		}
	}
	return api.WebFilter{}, 0
}

// identifyFirst handles packets of connections that wait or were refused.
func (n *nft) identifyFirst() {
	n.line("    %sgoto app_known", appKnown)
	n.line("    ct mark and 0x%08x == 0x%08x drop", appMask, appRefused)
	n.line("    ct state established ct mark and 0x%08x == 0x%08x goto classify", appMask, appWaiting)
}

// identified lets connections pass that were allowed with their app, also
// before the other side has answered.
func (n *nft) identified(modes []api.IpsMode) {
	allowed := fmt.Sprintf("ct state new ct mark and 0x%08x == 0x%08x ", appMask, appAllowed)
	for _, m := range modes {
		n.line("    %s%sgoto inspect_%s", allowed, inspectedBy(m), m)
	}
	n.line("    %saccept", allowed)
}

// identify writes the chains around the classifier. decide are the rules that
// find the policies for a packet.
func (n *nft) identify(decide []string) {
	n.line("  chain wait_for_app {")
	n.line("    ct mark set ct mark and 0x%08x or 0x%08x", ^uint32(appMask), appWaiting)
	n.line("    goto classify")
	n.line("  }")
	n.line("  chain classify {")
	n.line("    %saccept", connectOnly)
	n.line("    ct direction original queue flags bypass to %d", classify.Queue)
	n.line("    queue flags bypass to %d", classify.Queue+1)
	n.line("  }")
	n.line("  chain app_known {")
	// The policies also choose the bandwidth again, now that they know the app.
	n.line("    ct mark set ct mark and 0x%08x or 0x%08x", ^uint32(appMask|model.BandwidthMask), appRefused)
	n.line("    %s", strings.Join(append(decide, "drop"), "\n    "))
	n.line("  }")
	n.line("  chain refuse {")
	n.line("    ct state established meta l4proto tcp reject with tcp reset")
	n.line("    %s", verdicts[api.PolicyActionReject])
	n.line("  }")
	n.line("  chain unidentified {")
	n.line("    type filter hook forward priority filter + 1; policy accept;")
	n.line("    ct mark and 0x%08x != 0x%08x accept", appMask, appWaiting)
	n.line("    meta mark and 0x%08x != 0 accept", classify.Seen)
	n.line("    %saccept", connectOnly)
	n.line("    ct direction reply accept")
	n.line("    meta mark set meta mark or 0x%08x goto app_known", classify.Number(n.catalog(), apps.Unknown))
	n.line("  }")
}

// inspectWaiting shows the engines what passes before the app is known. They
// have to see a connection from its start: an engine that first meets it at a
// request does not match that request, and a request in two parts would hide.
// Which policy will decide is not known yet, so this looks at the zones.
func (n *nft) inspectWaiting(zones map[string]api.Zone, modes []api.IpsMode) {
	for i, m := range modes {
		ways := map[string][]string{} // by how rules name where a packet comes in
		add := func(from, to string) {
			in, w := "iifname", fmt.Sprintf("%q . %q", from, to)
			if n.vrfOf[from] != "" {
				in = "meta sdifname"
			}
			if !slices.Contains(ways[in], w) {
				ways[in] = append(ways[in], w)
			}
		}
		for _, p := range n.c.Policies {
			if model.Bool(p.Disabled) || p.To == model.Firewall || model.PolicyIps(n.c, p) != m {
				continue
			}
			for _, a := range zones[p.From].Interfaces {
				for _, b := range zones[p.To].Interfaces {
					add(a, b)
					add(b, a)
				}
			}
		}
		if len(ways) == 0 {
			continue
		}
		n.line("  chain waiting_%s {", m)
		n.line("    type filter hook forward priority filter + %d; policy accept;", i+2)
		// Without the engine this goes on. The policy decides about the rest.
		for _, in := range slices.Sorted(maps.Keys(ways)) {
			n.line("    ct mark and 0x%08x == 0x%08x %s . oifname { %s } queue flags bypass %s", appMask, appWaiting, in, strings.Join(ways[in], ", "), toQueue(m))
		}
		n.line("  }")
	}
}

func (n *nft) catalog() *apps.Catalog {
	if n.apps == nil {
		n.apps = apps.New(model.OwnApps(n.c))
	}
	return n.apps
}

// appGate writes the chain that a packet passes after p matched in all but the
// app. It reports false when p decides without knowing the app.
func (n *nft) appGate(p api.Policy, unsure bool, verdict string) bool {
	names := model.List(p.Apps)
	allow := p.Action == api.PolicyActionAllow
	filter, number := webFilter(n.c, p)
	wait := ""
	switch {
	case p.To == model.Firewall:
	case len(names) > 0 && !allow:
		wait = appUnknown + fmt.Sprintf("meta mark set meta mark or 0x%08x return", appMaybe)
	case len(names) > 0 || allow && (number > 0 || model.IdentifiesAll(n.c)):
		wait = appUnknown + "goto wait_for_app"
	case allow && unsure:
		wait = fmt.Sprintf("meta mark and 0x%08x == 0x%08x goto wait_for_app", classify.AppMask|appMaybe, appMaybe)
	}
	if wait == "" {
		return false
	}
	if number > 0 {
		n.line("  chain ask_%s {", p.Name)
		// Its next packets wait as well. Without the classifier the client tries
		// again, and then the policies decide without it.
		n.line("    ct mark set ct mark and 0x%08x or 0x%08x", ^uint32(appMask), appWaiting)
		n.line("    meta mark set meta mark and 0x%08x or 0x%08x queue to %d", ^uint32(classify.AppMask), number, classify.SiteQueue)
		n.line("  }")
		n.line("  chain blocked_%s {", p.Name)
		n.line("    counter name policy_%s", p.Name)
		n.line(`    log prefix "%s %s %s" group %d snaplen 128`, WebsitePrefix, p.Name, api.EventActionDeny, LogGroup)
		n.line("    goto refuse")
		n.line("  }")
	}
	n.line("  chain app_%s {", p.Name)
	if tag := setTag(n.c, p.SetTag); tag != "" && len(names) == 0 {
		// This policy decides whatever the app is, unless an earlier one is about
		// apps. The sender is chosen with the first packet, so its tag is now.
		n.line("    %smeta mark and 0x%08x == 0 %s", appUnknown, appMaybe, strings.TrimSpace(tag))
	}
	n.line("    %s", wait)
	if len(names) > 0 {
		var numbers []string
		found, _ := n.catalog().Match(names)
		for _, i := range found {
			numbers = append(numbers, fmt.Sprint(i+1))
		}
		n.line("    meta mark and 0x%08x != { %s } return", classify.AppMask, strings.Join(numbers, ", "))
	}
	if number > 0 {
		// A protocol that nobody knows names no website.
		unknown := classify.Number(n.catalog(), apps.Unknown)
		n.line("    meta mark and 0x%08x == 0 meta mark and 0x%08x != 0x%08x goto ask_%s", judged, classify.AppMask, unknown, p.Name)
		n.line("    meta mark and 0x%08x != 0 goto blocked_%s", classify.Blocked, p.Name)
		if filter.Unnamed != nil && *filter.Unnamed == api.WebFilterUnnamedBlock {
			n.line("    meta mark and 0x%08x == 0x%08x goto blocked_%s", classify.AppMask, unknown, p.Name)
		}
	}
	n.line("    %s", verdict)
	n.line("  }")
	return true
}

// decided returns the end of the rules of p. It keeps on the connection that
// it was allowed, so later packets do not ask for the app again.
func (n *nft) decided(p api.Policy) string {
	switch p.Action {
	case api.PolicyActionAllow:
		return fmt.Sprintf("ct mark set ct mark or 0x%08x accept", appAllowed)
	case api.PolicyActionReject:
		return "goto refuse"
	}
	return verdicts[p.Action]
}
