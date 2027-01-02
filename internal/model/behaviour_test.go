package model

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestBehaviour(t *testing.T) {
	c := Config{Behaviour: &api.Behaviour{Enabled: Ptr(true), LearnDays: Ptr(31), Exceptions: &[]string{"nobody"}, Checks: &[]api.BehaviourChecks{"sound"}}}
	if _, on := Behaviour(c); on {
		t.Error("it works without reporting")
	}
	c.Reporting = &api.Reporting{Enabled: Ptr(true)}
	v := &checker{c: c}
	if v.behaviour(); len(v.problems) != 3 {
		t.Errorf("%+v", v.problems)
	}
	c.Behaviour = &api.Behaviour{Enabled: Ptr(true), Checks: &[]api.BehaviourChecks{api.BehaviourChecksScan}}
	if !Checks(c, api.BehaviourChecksScan) || Checks(c, api.BehaviourChecksCountry) {
		t.Error("the wrong checks")
	}
	c.Quarantine = &api.Quarantine{Reasons: &[]api.QuarantineReasons{"scan"}}
	v = &checker{c: c}
	if v.behaviour(); len(v.problems) != 0 {
		t.Errorf("%+v", v.problems)
	}
}
