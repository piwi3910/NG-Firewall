package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func millis(v *float64) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf("%.1f ms", *v)
}

func (c *CLI) showLines(ctx context.Context) error {
	var s api.LinesStatus
	r, err := c.Client.GetInternetLines(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "LINE\tSTATE\tDELAY\tLOST\tWORKED\tOUTAGES\tNEXT TEST")
		for _, l := range s.Lines {
			state, lost, worked, next := "works", "-", "-", "-"
			switch {
			case !l.Measured:
				state = "not measured"
			case !l.Up:
				state = "no internet"
			}
			if l.LossPercent != nil {
				lost = fmt.Sprintf("%.1f %%", *l.LossPercent)
			}
			if l.AvailablePercent != nil {
				worked = fmt.Sprintf("%.2f %%", *l.AvailablePercent)
			}
			if l.NextTest != nil {
				next = stamp(*l.NextTest)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", l.Interface, state, millis(l.Milliseconds), lost, worked, l.Outages, next)
		}
		if len(s.Tests) > 0 {
			fmt.Fprintln(w, "\nTEST\tLINE\tDOWNLOAD\tUPLOAD\tDELAY\tWHILE FULL\tNOTES")
		}
		for _, t := range s.Tests[:min(len(s.Tests), 20)] {
			printTest(w, t)
		}
		if len(s.Outages) > 0 {
			fmt.Fprintln(w, "\nOUTAGE\tLINE\tUNTIL")
		}
		for _, o := range s.Outages[:min(len(s.Outages), 20)] {
			end := "lasts"
			if o.End != nil {
				end = stamp(*o.End)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", stamp(o.Start), o.Interface, end)
		}
	})
	return nil
}

func printTest(w io.Writer, t api.SpeedTest) {
	notes := model.Str(t.Error)
	if t.Shaped {
		notes += " traffic shaping on"
	}
	if t.Busy {
		notes += " line was in use"
	}
	fmt.Fprintf(w, "%s\t%s\t%.1f Mbit/s\t%.1f Mbit/s\t%.1f ms\t%s / %s\t%s\n", stamp(t.Time), t.Interface, t.DownloadMbit, t.UploadMbit, t.Milliseconds, millis(t.DownloadMilliseconds), millis(t.UploadMilliseconds), notes)
}

func (c *CLI) testSpeed(ctx context.Context, ws []string) error {
	if len(ws) != 1 {
		return errors.New("use: test speed <interface>")
	}
	began := time.Now()
	r, err := c.Client.StartSpeedTest(ctx, api.StartSpeedTestJSONRequestBody{Interface: ws[0]})
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "This takes about 20 seconds")
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		var p api.SpeedTestProgress
		r, err := c.Client.GetSpeedTest(ctx)
		if err := read(r, err, &p); err != nil {
			return err
		}
		if !p.Running || model.Str(p.Interface) != ws[0] {
			break
		}
	}
	var s api.LinesStatus
	r, err = c.Client.GetInternetLines(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	for _, t := range s.Tests {
		// The clocks of a remote command line and the firewall can differ a little.
		if t.Interface != ws[0] || t.Time.Before(began.Add(-time.Minute)) {
			continue
		}
		if t.Error != nil {
			return errors.New(*t.Error)
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "TEST\tLINE\tDOWNLOAD\tUPLOAD\tDELAY\tWHILE FULL\tNOTES")
			printTest(w, t)
		})
		return nil
	}
	return errors.New("the test ended without a result. See show internet-lines")
}
