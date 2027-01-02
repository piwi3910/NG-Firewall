package model

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestIncidentSettings(t *testing.T) {
	v := checker{c: Config{Incidents: &api.Incidents{Sensitivity: Ptr(api.IncidentsSensitivity("max")), Analysis: Ptr(api.IncidentsAnalysis("x"))}}}
	v.incidents()
	if len(v.problems) != 2 {
		t.Errorf("%v", v.problems)
	}
}

func TestOnlyAdministratorsSendIncidents(t *testing.T) {
	b := Config{Incidents: &api.Incidents{Enabled: Ptr(true), Sensitivity: Ptr(api.IncidentsSensitivityLow)}}
	if AccessChanged(Diff(Config{}, b)) {
		t.Error("an operator cannot turn detection on")
	}
	c := Clone(b)
	c.Incidents.Analysis = Ptr(api.IncidentsAnalysisAutomatic)
	if !AccessChanged(Diff(b, c)) || !AccessChanged(Diff(Config{}, c)) {
		t.Error("an operator can send incidents to the assistant")
	}
}
