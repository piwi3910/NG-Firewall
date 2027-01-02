package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// workloadEntries names the schedules or destinations.
func (c *CLI) workloadEntries(list string) []Option {
	t, _ := c.tree()["workloadBackup"].(map[string]any)
	l, _ := t[list].([]any)
	var out []Option
	for _, x := range l {
		if m, ok := x.(map[string]any); ok {
			name, _ := m["name"].(string)
			about, _ := m["description"].(string)
			out = append(out, Option{name, about})
		}
	}
	return out
}

func (c *CLI) workloadBackups(ctx context.Context) (s api.WorkloadBackupStatus, err error) {
	r, err := c.Client.GetWorkloadBackups(ctx)
	return s, read(r, err, &s)
}

// storedOptions offers the backups, and then what is in one.
func (c *CLI) storedOptions(ws []string) []Option {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s, err := c.workloadBackups(ctx)
	if err != nil {
		return nil
	}
	var out []Option
	for _, b := range s.Backups {
		if len(ws) == 0 {
			out = append(out, Option{b.Id, stamp(b.Started) + ", " + string(b.State)})
		} else if b.Id == ws[0] {
			for _, w := range b.Workloads {
				if w.Stored {
					out = append(out, Option{w.Name, strings.ReplaceAll(string(w.Type), "-", " ")})
				}
			}
		}
	}
	return out
}

var workloadBackupCommands = []command{
	{word: "run", help: "Run a schedule now", args: func(c *CLI, ws []string) []Option {
		if len(ws) == 0 {
			return c.workloadEntries("schedules")
		}
		return nil
	}},
	{word: "restore", help: "Bring back a container or virtual machine from a backup. Add as <name> for a copy next to it", args: func(c *CLI, ws []string) []Option {
		switch len(ws) {
		case 0, 1:
			return c.storedOptions(ws)
		case 2:
			return []Option{{"as", "Make a copy next to it"}}
		case 3:
			return []Option{{"<name>", "Name of the copy"}}
		}
		return nil
	}},
	{word: "delete", help: "Delete a backup", args: func(c *CLI, ws []string) []Option {
		if len(ws) == 0 {
			return c.storedOptions(ws)
		}
		return nil
	}},
	{word: "trust-new-key", help: "Forget the key of an sftp server that was installed again", args: func(c *CLI, ws []string) []Option {
		if len(ws) == 0 {
			return c.workloadEntries("destinations")
		}
		return nil
	}},
}

func (c *CLI) workloadBackup(ctx context.Context, ws []string) error {
	what, err := conf.Pick(arg(ws, 0), []string{"run", "restore", "delete", "trust-new-key"})
	usage := errors.New("use: workload-backup run <schedule> | restore <backup> <name> [as <new name>] | delete <backup> | trust-new-key <destination>")
	if err != nil {
		return usage
	}
	ws = ws[1:]
	if what == "restore" {
		if len(ws) != 2 && (len(ws) != 4 || ws[2] != "as") {
			return usage
		}
		body := api.RestoreWorkloadJSONRequestBody{Name: ws[1]}
		if len(ws) == 4 {
			body.As = &ws[3]
		}
		var s struct {
			Commit bool `json:"commit"`
		}
		r, err := c.Client.RestoreWorkload(ctx, ws[0], body)
		if err := read(r, err, &s); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The restore began. See how far it is with: show workload-backups")
		if s.Commit {
			fmt.Fprintln(c.Out, "The settings are in the draft. Commit them in configuration mode, and it starts once its data is there")
		}
		return nil
	}
	if len(ws) != 1 {
		return usage
	}
	switch what {
	case "run":
		r, err := c.Client.StartWorkloadBackup(ctx, api.StartWorkloadBackupJSONRequestBody{Schedule: ws[0]})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The backup began. See how far it is with: show workload-backups")
		return nil
	case "delete":
		r, err := c.Client.DeleteWorkloadBackup(ctx, ws[0])
		return read(r, err, nil)
	}
	r, err := c.Client.ForgetBackupKey(ctx, ws[0], &api.ForgetBackupKeyParams{Workloads: model.Ptr(true)})
	return read(r, err, nil)
}

func (c *CLI) showWorkloadBackups(ctx context.Context) error {
	s, err := c.workloadBackups(ctx)
	if err != nil {
		return err
	}
	if r := s.Running; r != nil {
		what := "Backup"
		if r.Restore {
			what = "Restore"
		}
		far := ""
		if r.TotalBytes != nil && r.Bytes != nil && *r.TotalBytes > 0 {
			far = fmt.Sprintf(", %d%% of %s", 100**r.Bytes / *r.TotalBytes, size(*r.TotalBytes))
		}
		fmt.Fprintf(c.Out, "%s of %s since %s: %s%s\n\n", what, r.Name, stamp(r.Started), r.Step, far)
	}
	maybe := func(t *time.Time) string {
		if t == nil {
			return "-"
		}
		return stamp(*t)
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DESTINATION\tSTATE\tCHECKED\tMESSAGE")
		for _, d := range s.Destinations {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.Name, d.State, maybe(d.Checked), model.Str(d.Message))
		}
	})
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SCHEDULE\tLAST\tNEXT\tRESULT")
		for _, x := range s.Schedules {
			result := model.Str(x.Error)
			if result == "" && x.Last != nil {
				result = "complete"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", x.Name, maybe(x.Last), maybe(x.Next), result)
		}
	})
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "BACKUP\tDESTINATION\tSTARTED\tSTATE\tHAS")
		for _, b := range s.Backups {
			var has []string
			for _, x := range b.Workloads {
				if x.Stored {
					has = append(has, x.Name)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", b.Id, b.Destination, stamp(b.Started), b.State, strings.Join(has, ", "))
		}
	})
	if s.PublicKey != nil {
		fmt.Fprintf(c.Out, "\nKey of this firewall for sftp servers:\n%s\n", *s.PublicKey)
	}
	return nil
}
