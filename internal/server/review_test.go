package server

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
)

// finding looks one up in an answer of the check.
func finding(t *testing.T, r map[string]any, id string) map[string]any {
	t.Helper()
	for _, f := range r["findings"].([]any) {
		if f := f.(map[string]any); f["id"] == id {
			return f
		}
	}
	return nil
}

func TestSecurityCheckOfDraft(t *testing.T) {
	s, net, local := newServer(t)
	net.do("GET", "/status/security-check", "", "", 401)
	c := s.engine.RawDraft()
	name := func(l []string) *[]string { return &l }
	c.Policies = append(c.Policies, api.Policy{Name: "let-in", From: "outside", To: "inside", Services: name([]string{"rdp"}), Action: api.PolicyActionAllow})
	if _, err := s.engine.SetDraft(s.engine.Draft().Revision, c); err != nil {
		t.Fatal(err)
	}
	const id = "dangerous-port/let-in"
	before := local.do("GET", "/status/security-check", "", "", 200)
	if finding(t, before, id) != nil {
		t.Error("the running configuration has what only the draft has")
	}
	after := local.do("GET", "/status/security-check?draft=true", "", "", 200)
	f := finding(t, after, id)
	if f == nil || f["new"] != true || f["importance"] != "high" {
		t.Fatalf("%v in %v", f, after["findings"])
	}
	if after["score"].(float64) >= 60 || before["score"].(float64) <= after["score"].(float64) {
		t.Errorf("score %v before, %v with an open port", before["score"], after["score"])
	}

	// It names a decision, not a change.
	local.do("POST", "/config/draft/advice", "", `{"finding":"`+id+`"}`, 409)
	local.do("POST", "/config/draft/advice", "", `{"finding":"unused/nothing"}`, 404)

	c = s.engine.RawDraft()
	c.SecurityCheck = &api.SecurityCheck{Accepted: &[]api.AcceptedFinding{{Finding: id, Reason: model.Ptr("A test")}}}
	if _, err := s.engine.SetDraft(s.engine.Draft().Revision, c); err != nil {
		t.Fatal(err)
	}
	f = finding(t, local.do("GET", "/status/security-check?draft=true", "", "", 200), id)
	if f["accepted"] != true || f["reason"] != "A test" {
		t.Errorf("not accepted: %v", f)
	}
}

func TestAdviceAppliesToDraft(t *testing.T) {
	s, _, local := newServer(t)
	c := s.engine.RawDraft()
	i := slices.IndexFunc(c.Policies, func(p api.Policy) bool { return p.Name == "inside-to-internet" })
	again := c.Policies[i]
	again.Name = "again"
	c.Policies = append(c.Policies, again)
	if _, err := s.engine.SetDraft(s.engine.Draft().Revision, c); err != nil {
		t.Fatal(err)
	}
	r := local.do("GET", "/status/security-check?draft=true", "", "", 200)
	at := slices.IndexFunc(r["findings"].([]any), func(f any) bool {
		return strings.HasSuffix(f.(map[string]any)["id"].(string), "/again")
	})
	if at < 0 {
		t.Fatalf("nothing about a policy that is there twice: %v", r["findings"])
	}
	id := r["findings"].([]any)[at].(map[string]any)["id"].(string)
	local.do("POST", "/config/draft/advice", "", fmt.Sprintf(`{"finding":%q}`, id), 200)
	if slices.ContainsFunc(s.engine.RawDraft().Policies, func(p api.Policy) bool { return p.Name == "again" && !model.Bool(p.Disabled) }) {
		t.Error("the draft still has it")
	}
	if finding(t, local.do("GET", "/status/security-check?draft=true", "", "", 200), id) != nil {
		t.Error("the finding is still there after its fix")
	}
	if slices.ContainsFunc(s.engine.View().Policies, func(p api.Policy) bool { return p.Name == "again" }) {
		t.Error("the fix went past the draft")
	}
}

func TestPoliciesWithUse(t *testing.T) {
	s, _, _ := newServer(t)
	s.Usage = review.OpenUsage(filepath.Join(t.TempDir(), "use.json"))
	s.Usage.Entered(s.engine.View())
	s.Usage.Sample(inRules, map[string]int64{"inside-to-internet": 0})
	s.Usage.Sample(inRules, map[string]int64{"inside-to-internet": 5})
	s.Usage.Restart(inRules, map[string]int64{"inside-to-internet": 7})(true)
	s.Usage.Sample(inRules, map[string]int64{"inside-to-internet": 2})
	l := s.withUse([]api.PolicyStatus{{Name: "inside-to-internet", Matches: 2}, {Name: "made-up", Matches: 1}})
	p := l[0]
	if p.Total == nil || *p.Total != 9 || p.Last == nil || time.Since(*p.Last) > time.Minute || p.Since == nil {
		t.Errorf("%+v", p)
	}
	if l[1].Total != nil || l[1].Last != nil {
		t.Errorf("a policy without a record: %+v", l[1])
	}
}
