package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) hostDevices(ctx context.Context) ([]api.HostDeviceStatus, error) {
	var s []api.HostDeviceStatus
	r, err := c.Client.GetHostDevices(ctx)
	err = read(r, err, &s)
	return s, err
}

func (c *CLI) showHostDevices(ctx context.Context) error {
	l, err := c.hostDevices(ctx)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "No devices are connected")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "NAME\tDEVICE\tWHAT IT IS\tTYPE\tPORT\tUSED BY\tSTATE")
		for _, d := range l {
			s := "connected"
			if d.Message != nil {
				s = *d.Message
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", or(d.Name, "-"), d.Device, d.Title, d.Kind, or(d.Port, "-"), cmp.Or(strings.Join(d.UsedBy, ", "), "-"), s)
		}
	})
	fmt.Fprintln(c.Out, "To use one, in configuration mode: set host-device <name> device <device>, then set container <name> host-device <name>")
	return nil
}

func (c *CLI) hostDeviceOptions() []Option {
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	l, _ := c.hostDevices(ctx)
	out := []Option{{"<device>", "As show host-devices lists it, such as usb:10c4:ea60:0001"}}
	for _, d := range l {
		if d.Connected && (d.ForContainers || d.ForVirtualMachines) {
			out = append(out, Option{d.Device, d.Title})
		}
	}
	return out
}
