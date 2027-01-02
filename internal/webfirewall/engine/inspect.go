package engine

import (
	"cmp"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// bodyLimit is how much of a body is inspected.
const bodyLimit = 1 << 20

// headerBody tells our own rules that a body was longer than that.
const headerBody = "X-Ngfw-Body"

const maxFindings = 10

// bodyKind says how to treat a body.
type bodyKind int

const (
	opaque bodyKind = iota // such as a picture: no rule reads it
	upload                 // the beginning tells enough
	whole                  // has to be read to its end
)

func kindOf(h http.Header) bodyKind {
	v := h.Get("Content-Type")
	t, _, err := mime.ParseMediaType(v)
	if err != nil {
		// The rules decide about something so strange. The start of the body
		// may still tell what it is.
		return whole
	}
	major, _, _ := strings.Cut(t, "/")
	switch {
	case t == "multipart/form-data":
		return upload
	case t == "application/octet-stream", major == "image", major == "video", major == "audio", major == "font":
		return opaque
	}
	return whole
}

// verdict is what the rules say about a request.
type verdict struct {
	attack   bool
	status   int // to answer with when it is an attack
	findings []api.WebFinding
}

// inspect applies the rules to a request. body is the start of its body, and
// more says that it goes on.
func inspect(w coraza.WAF, r *http.Request, source, uri string, body []byte, more bool) verdict {
	tx := w.NewTransaction()
	defer tx.Close()
	if tx.IsRuleEngineOff() {
		return verdict{}
	}
	tx.ProcessConnection(source, 0, "", 0)
	tx.ProcessURI(uri, r.Method, r.Proto)
	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("Host", r.Host)
	tx.SetServerName(r.Host)
	for _, v := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", v)
	}
	if more {
		size := "large"
		if kindOf(r.Header) == upload {
			size = "part"
		}
		tx.AddRequestHeader(headerBody, size)
	}
	it := tx.ProcessRequestHeaders()
	if it == nil {
		if len(body) > 0 && !(more && kindOf(r.Header) != upload) {
			it, _, _ = tx.WriteRequestBody(body)
		}
	}
	if it == nil {
		it, _ = tx.ProcessRequestBody()
	}
	v := judge(tx.MatchedRules())
	if it != nil {
		v.attack = true
		v.status = it.Status
	}
	if v.status < 400 {
		v.status = http.StatusForbidden
	}
	return v
}

// decides says whether a rule alone stops a request: the sum of all findings,
// and our own rules about requests that cannot be read.
func decides(rule int) bool {
	return rule == 949110 || rule == 949111 || rule < exceptionID || rule >= 200000 && rule < 201000
}

var severities = map[types.RuleSeverity]api.IpsSeverity{
	types.RuleSeverityEmergency: api.IpsSeverityCritical, types.RuleSeverityAlert: api.IpsSeverityCritical,
	types.RuleSeverityCritical: api.IpsSeverityCritical, types.RuleSeverityError: api.IpsSeverityMajor,
	types.RuleSeverityWarning: api.IpsSeverityMinor, types.RuleSeverityNotice: api.IpsSeverityInformational,
}

// weight sorts severities, the worst first.
var weight = map[api.IpsSeverity]int{api.IpsSeverityCritical: 0, api.IpsSeverityMajor: 1, api.IpsSeverityMinor: 2, api.IpsSeverityInformational: 3}

var categories = map[string]string{
	"attack-sqli": "SQL injection", "attack-xss": "cross-site scripting", "attack-rce": "running commands", "attack-lfi": "reading files",
	"attack-rfi": "loading a file from elsewhere", "attack-injection-php": "PHP injection", "attack-injection-java": "Java injection",
	"attack-injection-generic": "code injection", "attack-ssrf": "making the server connect elsewhere", "attack-ssti": "template injection",
	"attack-fixation": "session fixation", "attack-protocol": "malformed request", "attack-multipart-header": "malformed request",
	"attack-reputation-scanner": "scanner",
}

// judge collects what the rules found.
func judge(matched []types.MatchedRule) verdict {
	var v verdict
	for _, m := range matched {
		r := m.Rule()
		id := r.ID()
		if m.Message() == "" {
			continue
		}
		if decides(id) {
			v.attack = true
		}
		if id >= 949000 && id < 950000 || id >= 900000 && id < 910000 {
			continue // the sum, or how the rules prepare themselves
		}
		s, ok := severities[r.Severity()]
		if !ok || decides(id) {
			s = api.IpsSeverityMinor
		}
		f := api.WebFinding{Rule: id, Message: cut(m.Message(), 200), Severity: s}
		for _, t := range r.Tags() {
			if c := categories[t]; c != "" {
				f.Category = &c
				break
			}
		}
		places := 0
		for _, d := range m.MatchedDatas() {
			g := f
			var place api.WebFindingPlace
			place, name := where(d)
			g.Place = &place
			if name != "" {
				name = cut(name, 100)
				g.Field = &name
			}
			if !slices.ContainsFunc(v.findings, func(o api.WebFinding) bool { return key(o) == key(g) }) && places < 3 {
				v.findings = append(v.findings, g)
				places++
			}
		}
	}
	slices.SortStableFunc(v.findings, func(a, b api.WebFinding) int { return cmp.Compare(weight[a.Severity], weight[b.Severity]) })
	v.findings = v.findings[:min(len(v.findings), maxFindings)]
	return v
}

func key(f api.WebFinding) string {
	name := ""
	if f.Field != nil {
		name = *f.Field
	}
	return fmt.Sprint(f.Rule, " ", *f.Place, " ", name)
}

// where tells which part of a request matched, never with its contents.
func where(d types.MatchData) (api.WebFindingPlace, string) {
	switch n := d.Variable().Name(); {
	case strings.HasPrefix(n, "ARGS"), strings.HasPrefix(n, "FILES"), strings.HasPrefix(n, "MULTIPART"):
		return api.WebFindingPlaceParameter, d.Key()
	case strings.HasPrefix(n, "REQUEST_COOKIES"):
		return api.WebFindingPlaceCookie, d.Key()
	case strings.HasPrefix(n, "REQUEST_HEADERS"):
		return api.WebFindingPlaceHeader, d.Key()
	case n == "REQUEST_BODY", strings.HasPrefix(n, "REQBODY"), n == "XML":
		return api.WebFindingPlaceBody, ""
	case strings.HasPrefix(n, "REQUEST_URI"), n == "REQUEST_FILENAME", n == "REQUEST_BASENAME", n == "PATH_INFO", n == "QUERY_STRING":
		return api.WebFindingPlacePath, ""
	}
	return api.WebFindingPlaceRequest, ""
}

func cut(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
