package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var errPhone = errors.New("use: phone <name> [user <user>] [days <number>] [reach home|internet] [address <name or address>]")

func phoneArgs(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return []Option{{"<name>", "Name for the device, such as anna-phone"}}
	}
	if len(ws)%2 == 1 {
		return []Option{{"user", "User the device belongs to"}, {"days", "For a guest: how long it may connect"},
			{"reach", "What it may use"}, {"address", "Internet name or address of this firewall"}}
	}
	switch ws[len(ws)-1] {
	case "user":
		return c.userNames(nil)
	case "days":
		return []Option{{"<number>", "Days from now"}}
	case "reach":
		return []Option{{"home", "What devices in the inside network may use"}, {"internet", "Only the internet connection"}}
	case "address":
		return []Option{{"<address>", "Such as home.example.com"}}
	}
	return nil
}

func (c *CLI) phone(ctx context.Context, ws []string) error {
	if len(ws)%2 == 0 {
		return errPhone
	}
	req := api.PhoneRequest{Name: ws[0]}
	for i := 1; i < len(ws); i += 2 {
		v := ws[i+1]
		switch ws[i] {
		case "user":
			req.User = &v
		case "address":
			req.Address = &v
		case "reach":
			r := api.PhoneRequestReach(v)
			if !r.Valid() {
				return errPhone
			}
			req.Reach = &r
		case "days":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 3650 {
				return errors.New("use 1 to 3650 days")
			}
			end := time.Now().UTC().AddDate(0, 0, n).Format(time.RFC3339)
			req.Expires = &end
		default:
			return errPhone
		}
	}
	var before api.PhoneVpn
	r, err := c.Client.GetPhoneVpn(ctx)
	if err := read(r, err, &before); err != nil {
		return err
	}
	var v api.VpnClient
	r, err = c.Client.AddPhone(ctx, req)
	if err := read(r, err, &v); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "# Settings for %s. They are shown only now\n%s\n", v.Name, or(v.Config, ""))
	if err := drawQR(c.colours(), or(v.Config, "")); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Install the WireGuard app, tap + and scan this code. The device can connect now")
	if req.Address == nil {
		for _, w := range before.Warnings {
			fmt.Fprintf(c.Out, "Note: %s\n", w)
		}
	}
	return c.load(ctx)
}

// drawQR prints a QR code with two rows of dots in each line, black on white
// whatever the colours of the terminal are.
func drawQR(w io.Writer, text string) error {
	q, err := qr.Encode(text, qr.L)
	if err != nil {
		return err
	}
	const border = 2
	for y := -border; y < q.Size+border; y += 2 {
		var b strings.Builder
		for x := -border; x < q.Size+border; x++ {
			b.WriteString(map[[2]bool]string{{false, false}: " ", {true, false}: "▀", {false, true}: "▄", {true, true}: "█"}[[2]bool{q.Black(x, y), q.Black(x, y+1)}])
		}
		fmt.Fprintf(w, "\x1b[30;107m%s\x1b[0m\n", b.String())
	}
	return nil
}
