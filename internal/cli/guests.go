package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

var voucherSettings = []setting{
	{word: "count", help: "How many. The default is 1"},
	{word: "hours", help: "Time from the first use. The default is 24"},
	{word: "devices", help: "Devices that may use each. The default is 1"},
	{word: "days", help: "Days until an unused one ends. The default is 365"},
	{word: "for", help: "What they are for, such as a room, in quotes"},
}

func (c *CLI) guests(ctx context.Context) (api.GuestStatus, error) {
	var s api.GuestStatus
	r, err := c.Client.GetGuests(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showGuests(ctx context.Context) error {
	s, err := c.guests(ctx)
	if err != nil {
		return err
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "Guests do not have to sign in. Turn it on with: set guest-access enabled zone <zone> method terms")
		return nil
	}
	if s.Error != nil {
		fmt.Fprintf(c.Out, "FAULT: %s\n", *s.Error)
	}
	if s.Address != nil {
		fmt.Fprintf(c.Out, "Page: %s\n", *s.Address)
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tNAME\tADDRESSES\tCAME IN WITH\tSINCE\tUNTIL")
		for _, d := range s.Devices {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", d.Mac, or(d.Hostname, "-"), strings.Join(d.Addresses, " "), guestMethod(d), stamp(d.Since), stamp(d.Until))
		}
	})
	return nil
}

func guestMethod(d api.GuestDevice) string {
	switch {
	case d.User != nil:
		return "user " + *d.User
	case d.Voucher != nil:
		return strings.TrimSpace("voucher ending in " + *d.Voucher + " " + model.Str(d.Description))
	}
	return "terms"
}

func (c *CLI) vouchers(ctx context.Context) ([]api.Voucher, error) {
	var vs []api.Voucher
	r, err := c.Client.GetVouchers(ctx)
	return vs, read(r, err, &vs)
}

func (c *CLI) showVouchers(ctx context.Context) error {
	vs, err := c.vouchers(ctx)
	if err != nil {
		return err
	}
	c.printVouchers(vs)
	return nil
}

func (c *CLI) printVouchers(vs []api.Voucher) {
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CODE\tSTATE\tHOURS\tDEVICES\tENDS\tFOR")
		for _, v := range vs {
			ends := v.UseBefore
			if v.Until != nil {
				ends = *v.Until
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%d of %d\t%s\t%s\n", v.Code, v.State, v.Hours, v.Used, v.Devices, stamp(ends), or(v.Description, "-"))
		}
	})
}

func (c *CLI) voucher(ctx context.Context, ws []string) error {
	const use = `use: voucher add [count 10] [hours 24] [devices 1] [days 365] [for "Room 1"], or voucher delete <code>`
	op, err := conf.Pick(arg(ws, 0), []string{"add", "delete"})
	if err != nil {
		return errors.New(use)
	}
	if op == "delete" {
		if len(ws) != 2 {
			return errors.New(use)
		}
		r, err := c.Client.DeleteVoucher(ctx, ws[1])
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The voucher no longer works")
		return nil
	}
	m, err := readSettings(ws[1:], voucherSettings)
	if err != nil {
		return err
	}
	req := api.VoucherRequest{Description: optional(m, "for")}
	for word, to := range map[string]**int{"count": &req.Count, "hours": &req.Hours, "devices": &req.Devices, "days": &req.UseWithinDays} {
		if *to, err = number(m, word); err != nil {
			return err
		}
	}
	var vs []api.Voucher
	r, err := c.Client.CreateVouchers(ctx, req)
	if err := read(r, err, &vs); err != nil {
		return err
	}
	c.printVouchers(vs)
	return nil
}

func guestDevices(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	if s, err := c.guests(context.Background()); err == nil {
		for _, d := range s.Devices {
			out = append(out, Option{d.Mac, strings.TrimSpace(or(d.Hostname, "") + " " + guestMethod(d))})
		}
	}
	return out
}

func voucherCodes(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	if vs, err := c.vouchers(context.Background()); err == nil {
		for _, v := range vs {
			out = append(out, Option{v.Code, or(v.Description, string(v.State))})
		}
	}
	return out
}

func (c *CLI) portalImages(ctx context.Context) ([]api.PortalImage, error) {
	var l []api.PortalImage
	r, err := c.Client.GetPortalImages(ctx)
	return l, read(r, err, &l)
}

func (c *CLI) showPortalImages(ctx context.Context) error {
	l, err := c.portalImages(ctx)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "There are none. Add one with: portal-image add <file>")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "IMAGE\tSIZE\tUSED")
		for _, x := range l {
			used := "no"
			if x.Used {
				used = "yes"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", x.Name, size(x.Size), used)
		}
	})
	return nil
}

func (c *CLI) portalImage(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"add", "save", "delete"})
	if err != nil || len(ws) != 2 && op != "save" || len(ws) != 3 && op == "save" {
		return errors.New("use: portal-image add <file>, portal-image save <name> <file>, or portal-image delete <name>")
	}
	switch op {
	case "delete":
		r, err := c.Client.DeletePortalImage(ctx, ws[1])
		return read(r, err, nil)
	case "save":
		r, err := c.Client.GetPortalImage(ctx, ws[1])
		if err != nil {
			return err
		}
		if r.StatusCode != 200 {
			return read(r, nil, nil)
		}
		defer r.Body.Close()
		f, err := c.openFile(ws[2], os.O_CREATE|os.O_EXCL|os.O_WRONLY)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, r.Body)
		return errors.Join(err, f.Close())
	}
	f, err := c.openFile(ws[1], os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	var x api.PortalImage
	r, err := c.Client.UploadPortalImageWithBody(ctx, &api.UploadPortalImageParams{Name: filepath.Base(ws[1])}, "application/octet-stream", f)
	if err := read(r, err, &x); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Use it as %s, such as: set guest-access page block logo type image image %s\n", x.Name, x.Name)
	return nil
}

func portalImageNames(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	l, err := c.portalImages(context.Background())
	if err != nil {
		return nil
	}
	out := make([]Option, len(l))
	for i, x := range l {
		out[i] = Option{x.Name, size(x.Size)}
	}
	return out
}
