package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

func (c *CLI) incidents(ctx context.Context) (api.IncidentStatus, error) {
	var s api.IncidentStatus
	r, err := c.Client.GetIncidents(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showIncidents(ctx context.Context, ws []string) error {
	s, err := c.incidents(ctx)
	if err != nil {
		return err
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "Incident detection is off. Turn it on with: set incidents enabled")
		return nil
	}
	which, all := arg(ws, 0), false
	if which != "" && strings.HasPrefix("all", which) {
		which, all = "", true
	}
	if which != "" {
		for _, i := range s.Incidents {
			if i.Id == which {
				c.incident(i)
				return nil
			}
		}
		return errors.New("there is no such incident. See show incidents all")
	}
	fmt.Fprintf(c.Out, "%d of %d measurements have a baseline\n", s.Learned, s.Measurements)
	var list []api.Incident
	hidden := 0
	for _, i := range s.Incidents {
		if i.Decision == api.IncidentDecisionIgnore && !all {
			hidden++
			continue
		}
		list = append(list, i)
	}
	if len(list) == 0 {
		fmt.Fprintln(c.Out, "No incidents in the last 30 days")
	} else {
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "ID\tSTATE\tSEVERITY\tSTARTED\tINCIDENT\tPROBABLE CAUSE")
			for _, i := range list {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", i.Id, i.State, i.Severity, stamp(i.Started), i.Title, i.Cause)
			}
		})
	}
	if hidden > 0 {
		fmt.Fprintf(c.Out, "%d ignored. See them with: show incidents all\n", hidden)
	}
	return nil
}

func (c *CLI) incident(i api.Incident) {
	fmt.Fprintf(c.Out, "%s\n", i.Title)
	c.table(func(w io.Writer) {
		fmt.Fprintf(w, "State\t%s\nSeverity\t%s\nCategory\t%s\nStarted\t%s\n", i.State, i.Severity, i.Category, stamp(i.Started))
		if i.Ended != nil {
			fmt.Fprintf(w, "Resolved\t%s\n", stamp(*i.Ended))
		}
		fmt.Fprintf(w, "Probable cause\t%s\n", i.Cause)
		if len(i.Affected) > 0 {
			fmt.Fprintf(w, "Affected\t%s\n", strings.Join(i.Affected, ", "))
		}
		fmt.Fprintf(w, "Decision\t%s: %s\n", i.Decision, strings.Join(i.Reasons, ". "))
		if i.Verdict != nil {
			fmt.Fprintf(w, "Your verdict\t%s\n", *i.Verdict)
		}
	})
	if x := i.Commit; x != nil && x.Related && x.Previous > 0 {
		fmt.Fprintf(c.Out, "To undo commit %d: rollback %d, then commit\n", x.Version, x.Previous)
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "FIRST\tLAST\tTIMES\tACTIVE\tSEVERITY\tSOURCE\tABOUT\tSIGNAL")
		for _, x := range i.Signals {
			active := "no"
			if x.Active {
				active = "yes"
			}
			text, _, _ := strings.Cut(x.Text, "\n")
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n", stamp(x.Time), stamp(x.Last), x.Count, active, x.Severity, x.Source, x.Subject, text)
		}
	})
}

func (c *CLI) judgeIncident(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"analyze", "real", "false-alarm"})
	if err != nil || len(ws) != 2 {
		return errors.New("use: incident analyze|real|false-alarm <id>")
	}
	if op == "analyze" {
		var v api.Conversation
		r, err := c.Client.AnalyzeIncident(ctx, ws[1])
		if err := read(r, err, &v); err != nil {
			return err
		}
		return c.follow(ctx, v, 0)
	}
	r, err := c.Client.JudgeIncident(ctx, ws[1], api.IncidentJudgement{Verdict: api.IncidentVerdict(op)})
	if err := read(r, err, nil); err != nil {
		return err
	}
	if op == "real" {
		fmt.Fprintln(c.Out, "Noted as a real incident")
	} else {
		fmt.Fprintln(c.Out, "Noted. The same signals raise no alert for 30 days")
	}
	return nil
}

func incidentIDs(c *CLI, ws []string) []Option {
	var out []Option
	if s, err := c.incidents(context.Background()); err == nil && len(ws) == 0 {
		for _, i := range s.Incidents {
			out = append(out, Option{i.Id, i.Title})
		}
	}
	return out
}

func incidentArgs(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	return append([]Option{{"all", "Also those that the rules ignored"}}, incidentIDs(c, ws)...)
}
