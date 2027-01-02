package threats

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestRecord(t *testing.T) {
	dir := t.TempDir()
	open := func() *Manager {
		return New(filepath.Join(dir, "threats.json"), objects.New(filepath.Join(dir, "o.json"), func() {}))
	}
	m := open()
	c := model.Config{ThreatBlocking: &api.ThreatBlocking{Enabled: model.Ptr(true), Lists: &[]string{"bad"}}}
	m.lists = []string{"bad"}
	now := time.Now()
	m.add(map[string]int64{"threat_in_bad": 5, "early_bad": 100, "threat_out_bad": 1}, now)
	m.add(map[string]int64{"threat_in_bad": 7, "early_bad": 100, "threat_out_bad": 1}, now)
	m.add(map[string]int64{"threat_in_bad": 2, "early_bad": 10}, now) // loaded again
	m.add(map[string]int64{"threat_in_bad": 1000}, now.Add(-8*24*time.Hour))

	var told []events.Event
	events.Subscribe(func(e events.Event) { told = append(told, e) })
	try := func(at time.Time, listed api.EventListed) {
		m.Seen(api.Event{Time: at, Source: model.Ptr("192.168.1.9"), Destination: model.Ptr("198.51.100.1"), List: model.Ptr("bad"), Listed: &listed})
	}
	try(now.Add(-2*time.Hour), api.EventListedDestination)
	try(now.Add(-2*time.Hour+time.Minute), api.EventListedDestination)
	try(now, api.EventListedDestination)
	try(now, api.EventListedSource) // somebody outside is no device of ours
	if len(told) != 2 {
		t.Errorf("%d alerts, want one an hour", len(told))
	}

	m.Save()
	s := open().Status(c)
	if l := s.Lists[0]; l.PacketsIn != 119 || l.PacketsOut != 1 {
		t.Errorf("list: %+v", l)
	}
	if len(s.Hours) != 24 || s.Hours[23].PacketsIn+s.Hours[22].PacketsIn != 119 {
		t.Errorf("hours: %+v", s.Hours)
	}
	if len(s.Devices) != 1 || s.Devices[0].Attempts != 3 {
		t.Errorf("devices: %+v", s.Devices)
	}
}
