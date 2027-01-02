package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) showBandwidths(ctx context.Context) error {
	var s []api.BandwidthStatus
	r, err := c.Client.GetBandwidthStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "BANDWIDTH\tUPLOAD\tDOWNLOAD\tDROPPED PACKETS")
		for _, b := range s {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\n", b.Name, size(b.UploadBytes), size(b.DownloadBytes), b.DroppedPackets)
		}
	})
	return nil
}
