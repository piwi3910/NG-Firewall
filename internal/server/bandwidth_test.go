package server

import (
	"context"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestOpenConnectionsFollowTheBandwidth(t *testing.T) {
	now := time.Date(2026, 12, 31, 7, 0, 0, 0, time.UTC)
	var change func(uint32) uint32
	b := &Bandwidths{now: func() time.Time { return now }, mark: func(_ context.Context, _ model.Config, f func(uint32) uint32) error {
		change = f
		return nil
	}}
	c := model.Config{
		Bandwidths: &[]api.Bandwidth{{Name: "one", UploadMbit: model.Ptr(1)}, {Name: "video", UploadMbit: model.Ptr(2)}},
		TimeRanges: &[]api.TimeRange{{Name: "day", Periods: []api.TimePeriod{{Name: "x", Start: model.Ptr("08:00"), End: model.Ptr("16:00")}}}},
	}
	c.System.Timezone = model.Ptr("UTC")
	of := func(name string) uint32 { return model.PolicyBandwidth(c, api.Policy{Bandwidth: &name}) }
	step := func(want bool, what string) {
		t.Helper()
		change = nil
		b.Follow(context.Background(), c)
		if (change != nil) != want {
			t.Fatalf("%s: changed is %v", what, change != nil)
		}
	}
	step(false, "nothing has a bandwidth")
	c.Policies = []api.Policy{
		{Name: "a", Action: "continue", During: &[]string{"day"}, Bandwidth: model.Ptr("one")},
		{Name: "b", Action: "continue", Apps: &[]string{"youtube"}, Bandwidth: model.Ptr("video")},
	}
	step(true, "a commit")
	step(false, "the same again")
	now = now.Add(2 * time.Hour)
	step(true, "the time starts")
	video := of("video")
	if change(of("one")) != model.BandwidthAgain || change(video|0x7) != video || change(0) != model.BandwidthAgain {
		t.Error("wrong marks")
	}
	// Another number for the same bandwidth.
	bs := *c.Bandwidths
	c.Bandwidths = &[]api.Bandwidth{bs[1], bs[0]}
	step(true, "another order")
	if to := change(video); to != of("video") || to == video {
		t.Errorf("the app has %#x", to)
	}
	// Only a new connection can have an app when none counted before.
	c.Policies = []api.Policy{{Name: "a", Action: "continue", Bandwidth: model.Ptr("video")}}
	step(true, "for everything")
	c.Policies = []api.Policy{{Name: "b", Action: "continue", Apps: &[]string{"youtube"}, Bandwidth: model.Ptr("video")}}
	step(true, "for an app")
	video = of("video")
	if change(video|0x00300000) != video || change(video) != model.BandwidthAgain {
		t.Error("connections from before and after the commit are mixed up")
	}
	c.Policies = nil
	step(true, "no bandwidth is left")
	if change(video) != 0 {
		t.Error("a mark stays")
	}
	step(false, "and nothing after that")
}
