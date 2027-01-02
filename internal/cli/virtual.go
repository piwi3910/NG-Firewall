package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c *CLI) machines(ctx context.Context) ([]api.VirtualMachineStatus, error) {
	var s []api.VirtualMachineStatus
	r, err := c.Client.GetVirtualMachines(ctx)
	err = read(r, err, &s)
	return s, err
}

func (c *CLI) showMachines(ctx context.Context) error {
	s, err := measured(ctx, func() ([]api.VirtualMachineStatus, error) { return c.machines(ctx) },
		func(m api.VirtualMachineStatus) bool {
			return m.State == api.ModuleStateRunning && m.MemoryBytes == nil
		})
	if err != nil {
		return err
	}
	if len(s) == 0 {
		fmt.Fprintln(c.Out, "There are no virtual machines. In configuration mode: set virtual-machine <name>")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "MACHINE\tADDRESS\tHARDWARE ADDRESS\tDISKS TAKE\tMEMORY\tPROCESSOR\tSTATE")
		for _, m := range s {
			disks := "-"
			if m.DiskBytes != nil {
				disks = size(*m.DiskBytes)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", m.Name, or(m.Address, "-"), m.HardwareAddress, disks, used(m.MemoryBytes, m.CpuPercent), state(m.State, m.Message))
		}
	})
	fmt.Fprintln(c.Out, "Their screens are in the web interface, at Virtual machines")
	return nil
}

func machineArgs(c *CLI, ws []string) []Option {
	switch len(ws) {
	case 0:
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		out := []Option{{"<name>", "Name of the virtual machine"}}
		s, _ := c.machines(ctx)
		for _, m := range s {
			out = append(out, Option{m.Name, or(m.Address, "")})
		}
		return out
	case 1:
		return []Option{{"force", "Cut its power, without time to shut down"}}
	}
	return nil
}

func (c *CLI) restartMachine(ctx context.Context, ws []string) error {
	if len(ws) == 0 || len(ws) > 2 || len(ws) == 2 && ws[1] != "force" {
		return errors.New("use: restart virtual-machine <name> [force]")
	}
	r, err := c.Client.RestartVirtualMachine(ctx, ws[0], &api.RestartVirtualMachineParams{Force: model.Ptr(len(ws) == 2)})
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%s restarts. See: show virtual-machines\n", ws[0])
	return nil
}
