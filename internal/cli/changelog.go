package cli

import (
	"context"
	"fmt"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// showChangelog prints what is new in the newest version, in the named one, in all, or in our modules.
func (c *CLI) showChangelog(ctx context.Context, which string) error {
	var l api.Changelog
	r, err := c.Client.GetChangelog(ctx)
	if err := read(r, err, &l); err != nil {
		return err
	}
	if which == "modules" {
		if len(l.Modules) == 0 {
			fmt.Fprintln(c.Out, "No module came with a list of changes")
		}
		for i, m := range l.Modules {
			if i > 0 {
				fmt.Fprintln(c.Out)
			}
			fmt.Fprintf(c.Out, "%s, version %s of %s\n%s\n\n", m.Title, m.Version, stamp(m.Time), m.Url)
			for _, x := range m.Changes {
				fmt.Fprintf(c.Out, "- %s\n  %s\n", x.Text, x.Url)
			}
		}
		return nil
	}
	if len(l.Releases) == 0 {
		fmt.Fprintln(c.Out, "This version came without a list of changes")
		return nil
	}
	found := false
	for i, x := range l.Releases {
		if which == "all" || which == x.Version || which == "" && i == 0 {
			if found {
				fmt.Fprintln(c.Out)
			}
			found = true
			fmt.Fprintf(c.Out, "Version %s, %s\n%s\n", x.Version, x.Date, x.Url)
			if x.Text != "" {
				fmt.Fprintf(c.Out, "\n%s\n", x.Text)
			}
			if len(x.Changes) > 0 {
				fmt.Fprintln(c.Out)
			}
			for _, y := range x.Changes {
				fmt.Fprintf(c.Out, "- %s\n", y.Text)
				if u := model.Str(y.Url); u != "" {
					fmt.Fprintf(c.Out, "  %s\n", u)
				}
			}
		}
	}
	if !found {
		return fmt.Errorf("there is no version %s up to the one that runs, %s. See all with: show changelog all", which, l.Version)
	}
	return nil
}
