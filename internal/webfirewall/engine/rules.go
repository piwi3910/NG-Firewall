// Package engine inspects requests with OWASP Coraza and the OWASP Core Rule
// Set. Only the program kvguard-webfirewall uses it.
package engine

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
)

var (
	//go:embed base.conf
	base string
	//go:embed apps/nextcloud.conf
	nextcloud string
	//go:embed apps/wordpress.conf
	wordpress string
)

var apps = map[api.WebFirewallApp]string{
	api.WebFirewallAppNextcloud: nextcloud,
	api.WebFirewallAppWordpress: wordpress,
}

// The Core Rule Set allows what a plain web site needs. Applications of today
// also change and delete things, and take uploads of any type.
const setup = `
SecAction "id:10010,phase:1,pass,nolog,t:none,setvar:tx.crs_setup_version=%s,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%[2]d"
SecAction "id:10011,phase:1,pass,nolog,t:none,setvar:'tx.plugin_allowed_methods_1=|PUT| |PATCH| |DELETE|'"
SecAction "id:10012,phase:1,pass,nolog,t:none,setvar:'tx.plugin_allowed_request_content_type_1=|application/octet-stream| |text/plain| |application/x-ndjson| |application/csp-report| |application/reports+json|'"
`

// exceptionID is the number of the first rule made from an exception.
const exceptionID = 20000

// directives writes everything the engine has to know for a service.
func directives(s webfirewall.Service) string {
	var b strings.Builder
	b.WriteString(base)
	mode := "DetectionOnly"
	if s.Mode == api.WebFirewallModeBlock {
		mode = "On"
	}
	fmt.Fprintf(&b, "\nSecRuleEngine %s\nSecRequestBodyLimit %d\nSecRequestBodyInMemoryLimit %[2]d\n", mode, bodyLimit)
	fmt.Fprintf(&b, setup, strings.ReplaceAll(crs.Version, ".", ""), max(s.Level, 1))
	for _, a := range s.Apps {
		b.WriteString(apps[a] + "\n")
	}
	for i, x := range s.Exceptions {
		b.WriteString(exception(exceptionID+i, x))
	}
	b.WriteString("Include @owasp_crs/REQUEST-*.conf\n")
	return b.String()
}

// exception writes one exception. The configuration check has made sure that
// its values cannot mean anything else here.
func exception(id int, x api.WebFirewallRuleException) string {
	field := model.Str(x.Field)
	rules := []string{"10001", "200000-999999"}
	if x.Rule != nil {
		rules = []string{fmt.Sprint(*x.Rule)}
	}
	var ctl []string
	switch {
	case field != "":
		for _, r := range rules {
			for _, c := range []string{"ARGS", "ARGS_GET", "ARGS_POST", "ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES", "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES", "REQUEST_HEADERS", "FILES", "FILES_NAMES"} {
				ctl = append(ctl, "ctl:ruleRemoveTargetById="+r+";"+c+":"+field)
			}
		}
	case x.Rule != nil:
		ctl = append(ctl, "ctl:ruleRemoveById="+rules[0])
	default:
		ctl = append(ctl, "ctl:ruleEngine=Off")
	}
	do := fmt.Sprintf(`"id:%d,phase:1,pass,nolog,t:none,%s"`, id, strings.Join(ctl, ","))
	if p := strings.TrimRight(model.Str(x.Path), "/"); p != "" {
		return fmt.Sprintf("SecRule REQUEST_FILENAME \"@rx ^%s(?:/|$)\" %s\n", regexp.QuoteMeta(p), do)
	}
	return "SecAction " + do + "\n"
}

// Compile prepares the inspection for a service.
func Compile(s webfirewall.Service) (coraza.WAF, error) {
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(directives(s)))
	if err != nil {
		return nil, fmt.Errorf("web firewall for %s: %w", s.Name, err)
	}
	return w, nil
}
