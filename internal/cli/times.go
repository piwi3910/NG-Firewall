package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// showTimeRanges lists the next times of each time range of the running configuration.
func (c *CLI) showTimeRanges(ctx context.Context) error {
	var cfg model.Config
	r, err := c.Client.GetRunningConfig(ctx)
	if err := read(r, err, &cfg); err != nil {
		return err
	}
	now := time.Now()
	zone := model.Location(cfg)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "TIME RANGE\tNOW\tFROM\tUNTIL")
		for _, r := range model.List(cfg.TimeRanges) {
			name, holds := r.Name, "no"
			l := model.Ahead(cfg, []string{r.Name}, now, 3)
			if len(l) == 0 {
				fmt.Fprintf(w, "%s\tno\tnever again\t\n", name)
			}
			for i, x := range l {
				if i == 0 && x.Within(now) {
					holds = "yes"
				}
				const form = "Mon 2006-01-02 15:04"
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, holds, x.From.In(zone).Format(form), x.To.In(zone).Format(form))
				name, holds = "", ""
			}
		}
	})
	return nil
}
