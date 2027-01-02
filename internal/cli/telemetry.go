package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) telemetry(ctx context.Context) error {
	var s []api.TelemetryStatus
	r, err := c.Client.GetTelemetryStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if len(s) == 0 {
		fmt.Fprintln(c.Out, "Nothing is sent. Set a destination with: set telemetry")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DESTINATION\tTYPE\tSTATE\tSENT\tLOST\tLAST SENT")
		for _, x := range s {
			last := "-"
			if x.LastSent != nil {
				last = stamp(*x.LastSent)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\n", x.Name, x.Type, x.State, x.Sent, x.Lost, last)
			if x.Error != nil {
				fmt.Fprintf(w, "\t%s\n", *x.Error)
			}
		}
	})
	return nil
}
