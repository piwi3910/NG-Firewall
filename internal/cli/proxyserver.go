package cli

import (
	"context"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c *CLI) showProxy(ctx context.Context) error {
	var s api.ProxyServerStatus
	r, err := c.Client.GetProxyStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	switch {
	case !s.Active:
		fmt.Fprintln(c.Out, "Off. Turn it on with: set proxy from <zone> and set proxy enabled true")
		return nil
	case !s.Running:
		fmt.Fprintln(c.Out, "The proxy does not answer")
	default:
		fmt.Fprintf(c.Out, "Running. %d requests refused, %d connections failed since the start\n", s.Refused, s.Failed)
	}
	w := tabwriter.NewWriter(c.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "\nPROTOCOL\tPORT\tOPEN\tTOTAL")
	for _, p := range s.Protocols {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\n", p.Protocol, p.Port, p.Open, p.Total)
	}
	if len(s.Clients) > 0 {
		fmt.Fprintln(w, "\nDEVICE\tUSER\tOPEN\tTOTAL\tLAST USED")
		for _, x := range s.Clients {
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\n", x.Address, or(model.Ptr(model.Str(x.User)), "-"), x.Open, x.Total, x.Seen.Local().Format(time.DateTime))
		}
	}
	return w.Flush()
}
