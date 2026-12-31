package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// span writes a short time the way people compare them.
func span(s *float64) string {
	if s == nil {
		return "-"
	}
	x := max(*s, -*s)
	switch {
	case x < 1e-3:
		return fmt.Sprintf("%.1f us", *s*1e6)
	case x < 1:
		return fmt.Sprintf("%.1f ms", *s*1e3)
	}
	return fmt.Sprintf("%.1f s", *s)
}

func age(s *int64) string {
	if s == nil {
		return "never"
	}
	return fmt.Sprintf("%d s ago", *s)
}

func (c *CLI) showTime(ctx context.Context) error {
	var s api.TimeStatus
	r, err := c.Client.GetTimeStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	switch {
	case s.Error != nil:
		fmt.Fprintf(c.Out, "FAULT: %s\n", *s.Error)
	case s.Synchronized:
		fmt.Fprintf(c.Out, "The clock follows %s, stratum %d. It is right to within %s.\n", or(s.Source, "several sources"), model.Int(s.Stratum), span(s.AccuracySeconds))
	default:
		fmt.Fprintln(c.Out, "The clock follows no source.")
	}
	if s.Requests != nil {
		fmt.Fprintf(c.Out, "%d requests of devices, %d without an answer because they asked too often.\n", *s.Requests, *s.Dropped)
	}
	if !s.Serving {
		fmt.Fprintln(c.Out, "No zone may ask for the time. To allow it: set zone <zone> access ntp")
	}
	if len(s.Sources) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "SOURCE\tADDRESS\tSTATE\tSTRATUM\tANSWERS\tLAST\tCLOCK IS AHEAD\tCHECKED")
			for _, x := range s.Sources {
				name, checked, stratum := x.Name, "no", "-"
				if model.Bool(x.Pulse) {
					name += " (pulse)"
				}
				if x.Authenticated != nil {
					checked = string(*x.Authenticated)
				}
				if x.Stratum != nil {
					stratum = fmt.Sprint(*x.Stratum)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d of 8\t%s\t%s\t%s\n", name, or(x.Address, "-"), x.State, stratum, x.Answered, age(x.LastSeconds), span(x.OffsetSeconds), checked)
			}
		})
	}
	if len(s.Receivers) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "RECEIVER\tDEVICE\tSTATE\tSATELLITES\tPULSE\tPROBLEM")
			for _, x := range s.Receivers {
				state, satellites, pulse := "fault", "-", "no"
				if x.Working {
					state = "works"
				}
				if x.Satellites != nil {
					satellites = fmt.Sprint(*x.Satellites)
					if x.InView != nil {
						satellites += fmt.Sprintf(" of %d", *x.InView)
					}
				}
				if model.Bool(x.Pulse) {
					pulse = "yes"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", x.Name, x.Device, state, satellites, pulse, or(x.Error, ""))
			}
		})
	}
	if len(s.Clients) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "DEVICE\tREQUESTS\tNOT ANSWERED\tLAST")
			for _, x := range s.Clients {
				fmt.Fprintf(w, "%s\t%d\t%d\t%s\n", x.Address, x.Requests, x.Dropped, age(x.LastSeconds))
			}
		})
	}
	return nil
}

func (c *CLI) showTimeDevices(ctx context.Context) error {
	var s []api.TimeDevice
	r, err := c.Client.GetTimeDevices(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if len(s) == 0 {
		fmt.Fprintln(c.Out, "There is no serial port, pulse or clock device. Plug a receiver in and look again.")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tTYPE\tWHAT IT IS")
		for _, x := range s {
			fmt.Fprintf(w, "%s\t%s\t%s\n", x.Path, x.Kind, x.Label)
		}
	})
	return nil
}
