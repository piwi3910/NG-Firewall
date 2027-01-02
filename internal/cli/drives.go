package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const driveUsage = "use: drive mirror <drive> erase or drive remove <drive> erase"

func (c *CLI) drives(ctx context.Context) (api.DriveStatus, error) {
	var s api.DriveStatus
	r, err := c.Client.GetDrives(ctx)
	return s, read(r, err, &s)
}

var driveStates = map[api.DriveState]string{
	api.DriveStateSystem: "in use", api.DriveStateGood: "mirrored", api.DriveStateRebuilding: "being filled", api.DriveStateFailed: "failed",
	api.DriveStateMissing: "missing", api.DriveStateFree: "free", api.DriveStateUnusable: "cannot be used",
}

func (c *CLI) showDrives(ctx context.Context) error {
	s, err := c.drives(ctx)
	if err != nil {
		return err
	}
	if !s.Supported {
		fmt.Fprintln(c.Out, or(s.Reason, ""))
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DRIVE\tSIZE\tMODEL\tSERIAL\tSTATE")
		for _, d := range s.Drives {
			capacity, state := "-", driveStates[d.State]
			if d.Size != nil {
				capacity = size(*d.Size)
			}
			if d.Percent != nil {
				state += fmt.Sprintf(", %d%%", *d.Percent)
			}
			if d.Reason != nil {
				state += ". " + *d.Reason
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", d.Name, capacity, or(d.Model, "-"), or(d.Serial, "-"), state)
		}
	})
	switch s.State {
	case api.DriveStatusStateSingle:
		fmt.Fprintln(c.Out, "\nEverything is on one drive. Mirror it to a free one with: drive mirror <drive> erase")
	case api.DriveStatusStatePreparing:
		fmt.Fprintln(c.Out, "\nThe drives are being mirrored. Until that is done, everything is on one drive")
	case api.DriveStatusStateRebuilding:
		fmt.Fprintln(c.Out, "\nA drive is being filled. Do not unplug the others")
	case api.DriveStatusStateDegraded:
		fmt.Fprintln(c.Out, "\nA drive is not working. Replace it, then use the new one with: drive mirror <drive> erase")
	case api.DriveStatusStateMirrored:
		fmt.Fprintln(c.Out, "\nEverything is on every drive of the mirror")
	}
	if j := s.Job; j != nil {
		if j.Error != nil {
			fmt.Fprintf(c.Out, "This did not work (%s): %s\n", j.Step, *j.Error)
		} else {
			fmt.Fprintf(c.Out, "Now %s\n", j.Step)
		}
	}
	if s.Undone != nil {
		fmt.Fprintf(c.Out, "The firewall did not start from the new drive, so it runs from the first one again. %s\n", *s.Undone)
	}
	return nil
}

func (c *CLI) drive(ctx context.Context, ws []string) error {
	op, name := arg(ws, 0), arg(ws, 1)
	if op != "mirror" && op != "remove" || name == "" || len(ws) > 3 {
		return errors.New(driveUsage)
	}
	if arg(ws, 2) != "erase" && name != "missing" {
		return fmt.Errorf("everything on %s is erased. To do it, type: drive %s %s erase", name, op, name)
	}
	if op == "remove" {
		r, err := c.Client.RemoveDrive(ctx, api.RemoveDriveJSONRequestBody{Drive: name})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The drive is being taken out. Unplug it when show drives no longer has it as mirrored")
		return nil
	}
	s, err := c.drives(ctx)
	if err != nil {
		return err
	}
	r, err := c.Client.MirrorDrive(ctx, api.MirrorDriveJSONRequestBody{Drive: name})
	if err := read(r, err, nil); err != nil {
		return err
	}
	if s.State == api.DriveStatusStateSingle {
		fmt.Fprintln(c.Out, "Everything is being copied. Then the firewall restarts once, and goes on by itself. Follow it with: show drives")
	} else {
		fmt.Fprintln(c.Out, "The drive is being filled while the firewall works. Follow it with: show drives")
	}
	return nil
}

// drivesFor offers drives in some states.
func drivesFor(states ...api.DriveState) func(*CLI, []string) []Option {
	return func(c *CLI, ws []string) []Option {
		if len(ws) == 1 {
			return []Option{{"erase", "Yes, erase everything on this drive"}}
		}
		if len(ws) > 1 {
			return nil
		}
		s, _ := c.drives(context.Background())
		out := []Option{}
		for _, d := range s.Drives {
			for _, x := range states {
				if d.State == x {
					out = append(out, Option{d.Name, or(d.Model, driveStates[d.State])})
				}
			}
		}
		return out
	}
}

var driveCommands = []command{
	{word: "mirror", help: "Keep everything on this drive too, or replace a failed one with it. Erases it", args: drivesFor(api.DriveStateFree, api.DriveStateFailed)},
	{word: "remove", help: "Take a drive out of the mirror, and erase it", args: drivesFor(api.DriveStateGood, api.DriveStateRebuilding, api.DriveStateFailed, api.DriveStateMissing)},
}
