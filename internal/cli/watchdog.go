package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c *CLI) showWatchdog(ctx context.Context) error {
	var s api.WatchdogStatus
	r, err := c.Client.GetWatchdogStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	at := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.Local().Format(time.DateTime)
	}
	c.table(func(w io.Writer) {
		line := func(k string, v any) { fmt.Fprintf(w, "%s\t%v\n", k, v) }
		line("Restart when the firewall hangs", s.Hang.State)
		if s.Hang.Message != nil {
			line("Note", *s.Hang.Message)
		}
		if s.Hang.Device != nil {
			where := "in software"
			if model.Bool(s.Hang.Hardware) {
				where = "in hardware"
			}
			line("Watchdog", *s.Hang.Device+", "+where)
		}
		if s.Hang.LastRestart != nil {
			line("Last unexpected start", at(s.Hang.LastRestart)+". "+model.Str(s.Hang.LastReason))
		}
		line("Restarts by rules in 24 hours", s.Restarts)
	})
	if len(s.Rules) == 0 {
		return nil
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "RULE\tSTATE\tSINCE\tATTEMPTS\tPROBLEM\tLAST ACTION")
		for _, x := range s.Rules {
			did := model.Str(x.LastAction)
			if did != "" {
				did = at(x.LastActionAt) + " " + did
			}
			if x.LastActionError != nil {
				did += ": " + *x.LastActionError
			}
			if x.Next != nil {
				did = strings.TrimPrefix(did+". Next at "+at(x.Next), ". ")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", x.Name, x.State, at(x.Since), x.Attempts, model.Str(x.Error), did)
		}
	})
	return nil
}
