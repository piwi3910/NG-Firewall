package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestDesk(t *testing.T) {
	d := newDesks(t.TempDir())
	start := time.Now()
	of := func(id string) api.Desk { return api.Desk{Favourites: &[]string{id}} }
	for i := range deskPeople + 5 {
		if err := d.set(fmt.Sprint("person", i), of(fmt.Sprint("/", i)), start.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	all, err := d.read()
	if err != nil || len(all) != deskPeople {
		t.Fatalf("%d people are kept, want %d: %v", len(all), deskPeople, err)
	}
	if _, old := all["person4"]; old {
		t.Error("the one who saved longest ago is still there")
	}
	if got := model.List(all["person7"].Desk.Favourites); len(got) != 1 || got[0] != "/7" {
		t.Errorf("person7 has %v", got)
	}
	var refused *statusError
	if err := d.set("person7", of(strings.Repeat("x", deskLimit)), start); !errors.As(err, &refused) {
		t.Errorf("too much was saved: %v", err)
	}
}

func TestDeskIsPersonal(t *testing.T) {
	_, remote, local := newServer(t)
	remote.do("GET", "/desk", "", "", 401)
	for _, bad := range []string{`{"id":"a","name":"Mine"}`, `{"id":"a","name":"Mine","cards":null}`, `{"name":"Mine","cards":[]}`} {
		local.do("PUT", "/desk", "", `{"dashboards":[`+bad+`]}`, 400)
	}
	local.do("PUT", "/desk", "", `{"dashboards":[{"id":"a","name":"Mine","cards":[{"id":"1","kind":"traffic","width":6,"height":3,"options":{"interface":"b0"}}]}]}`, 204)
	if got := local.do("GET", "/desk", "", "", 200); len(got["dashboards"].([]any)) != 1 {
		t.Errorf("the dashboards are not there: %v", got)
	}
}

func TestDeskFollowsNames(t *testing.T) {
	s := &Server{desks: newDesks(t.TempDir())}
	card := func(i string) api.DashboardCard {
		return api.DashboardCard{Kind: "traffic", Options: &map[string]string{"interface": i}}
	}
	boards := []api.Dashboard{{Id: "a", Cards: []api.DashboardCard{card("vlan1"), card("vlan2")}}}
	if err := s.desks.set("ann", api.Desk{Dashboards: &boards}, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.RenamedDesks([]model.Renamed{
		{Collection: "users", From: "ann", To: "anna"},
		{Collection: "interfaces", From: "vlan1", To: "vlan2"},
		{Collection: "interfaces", From: "vlan2", To: "guests"},
	})
	all, err := s.desks.read()
	if err != nil || len(all) != 1 {
		t.Fatal(all, err)
	}
	cards := (*all["anna"].Desk.Dashboards)[0].Cards
	if a, b := (*cards[0].Options)["interface"], (*cards[1].Options)["interface"]; a != "vlan2" || b != "guests" {
		t.Errorf("the cards show %s and %s", a, b)
	}
}
