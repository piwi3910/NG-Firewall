package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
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
