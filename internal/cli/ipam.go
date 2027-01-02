package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

var freeAddressSettings = []setting{
	{word: "count", help: "This many addresses in a row, such as for DHCP"},
	{word: "length", help: "A network with this prefix length instead, such as 24"},
}

func (c *CLI) subnetArg(ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	return c.entryNames(schema.Root.ByJSON("subnets"), c.tree())
}

func freeAddressArgs(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return c.subnetArg(ws)
	}
	return settingOptions(freeAddressSettings)(c, ws[1:])
}

func (c *CLI) showAddressPlan(ctx context.Context, subnet string) error {
	var s api.AddressPlan
	r, err := c.Client.GetAddressPlan(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	found := false
	c.table(func(w io.Writer) {
		if subnet == "" {
			fmt.Fprintln(w, "SUBNET\tNETWORK\tUSED\tNEXT FREE\tFIREWALLS\tDESCRIPTION")
		}
		for _, x := range s.Subnets {
			if subnet == "" {
				fmt.Fprintf(w, "%s%s\t%s\t%.0f%%\t%s\t%s\t%s\n", strings.Repeat("  ", x.Depth), x.Name, x.Prefix, x.UsedPercent, or(x.NextFree, "-"), strings.Join(x.Firewalls, ", "), or(x.Description, ""))
			} else if x.Name == subnet {
				found = true
				fmt.Fprintln(w, "ADDRESS\tKNOWN FROM\tNAME\tHARDWARE\tFIREWALL")
				for _, u := range x.Uses {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", u.Address, u.Kind, u.Name, or(u.Mac, "-"), or(u.Firewall, "-"))
				}
			}
		}
	})
	if subnet != "" && !found {
		return fmt.Errorf("there is no subnet named %q", subnet)
	}
	for _, x := range s.Warnings {
		fmt.Fprintln(c.Out, "Warning: "+x)
	}
	return nil
}

func (c *CLI) freeAddress(ctx context.Context, ws []string) error {
	if len(ws) == 0 {
		return errors.New("name a subnet, such as free-address lan")
	}
	m, err := readSettings(ws[1:], freeAddressSettings)
	if err != nil {
		return err
	}
	q := api.FreeAddressRequest{Subnet: ws[0]}
	if q.Count, err = number(m, "count"); err != nil {
		return err
	}
	if q.PrefixLength, err = number(m, "length"); err != nil {
		return err
	}
	var a api.FreeAddress
	r, err := c.Client.FindFreeAddress(ctx, q)
	if err := read(r, err, &a); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, a.Address)
	for _, x := range a.Warnings {
		fmt.Fprintln(c.Out, "Warning: "+x)
	}
	return nil
}
