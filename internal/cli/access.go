package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

var roleNames = []string{"admin", "operator", "viewer", "updater", "metrics"}

func (c *CLI) userNames(ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	list, _ := c.tree()["users"].([]any)
	for _, e := range list {
		out = append(out, Option{fmt.Sprint(e.(conf.Tree)["name"]), ""})
	}
	return out
}

func (c *CLI) tokenOptions(ws []string) []Option {
	switch len(ws) {
	case 0:
		return c.userNames(nil)
	case 1:
		return []Option{{"<name>", "What the token is for"}}
	}
	var out []Option
	for _, r := range roleNames {
		out = append(out, Option{r, "Allow no more than this role"})
	}
	return append(out, Option{"<days>", "How long it works"})
}

func (c *CLI) session(ctx context.Context) (api.Session, error) {
	var s api.Session
	r, err := c.Client.GetSession(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) newPassword(user string) (string, error) {
	p, err := c.ReadPassword("New password for " + user + ": ")
	if err != nil {
		return "", err
	}
	again, err := c.ReadPassword("Repeat the new password: ")
	if err != nil {
		return "", err
	}
	if again != p {
		return "", errors.New("the passwords differ")
	}
	return p, nil
}

func (c *CLI) password(ctx context.Context, user string) error {
	s, err := c.session(ctx)
	if err != nil {
		return err
	}
	if user != "" && user != s.Username {
		p, err := c.newPassword(user)
		if err != nil {
			return err
		}
		r, err := c.Client.SetUserPassword(ctx, user, api.NewPassword{Password: p})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "Password changed")
		return nil
	}
	var p api.PasswordChange
	user = s.Username
	if user == "root" {
		user = "admin" // the way back in from the console
	} else if p.Current, err = c.ReadPassword("Current password: "); err != nil {
		return err
	}
	if p.New, err = c.newPassword(user); err != nil {
		return err
	}
	r, err := c.Client.ChangePassword(ctx, p)
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Password changed")
	return nil
}

func (c *CLI) twoFactor(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"enable", "disable", "reset"})
	if err != nil {
		return errors.New("use: two-factor enable|disable, or two-factor reset <user>")
	}
	switch op {
	case "reset":
		if len(ws) != 2 {
			return errors.New("use: two-factor reset <user>")
		}
		r, err := c.Client.ResetTwoFactor(ctx, ws[1])
		if err := read(r, err, nil); err != nil {
			return err
		}
	case "enable":
		var t api.TwoFactorSetup
		r, err := c.Client.BeginTwoFactor(ctx)
		if err := read(r, err, &t); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Add this secret to your authenticator app:\n\n  %s\n\n", t.Secret)
		code, err := c.ReadPassword("Code the app shows now: ")
		if err != nil {
			return err
		}
		var codes api.RecoveryCodes
		r, err = c.Client.EnableTwoFactor(ctx, api.Code{Code: code})
		if err := read(r, err, &codes); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "The second factor is on. Keep these codes in a safe place. Each works once if you lose the app:\n\n  %s\n\n", strings.Join(codes.Codes, "\n  "))
		return nil
	case "disable":
		code, err := c.ReadPassword("Code from your authenticator app: ")
		if err != nil {
			return err
		}
		r, err := c.Client.DisableTwoFactor(ctx, api.Code{Code: code})
		if err := read(r, err, nil); err != nil {
			return err
		}
	}
	fmt.Fprintln(c.Out, "The second factor is off")
	return nil
}

func (c *CLI) token(ctx context.Context, ws []string) error {
	const use = "use: token add <user> <name> [role] [days], or token delete <user> <name>"
	op, err := conf.Pick(arg(ws, 0), []string{"add", "delete"})
	if err != nil || len(ws) < 3 {
		return errors.New(use)
	}
	user, name := ws[1], ws[2]
	if op == "delete" {
		r, err := c.Client.DeleteToken(ctx, user, name)
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The token no longer works")
		return nil
	}
	req := api.TokenRequest{Name: name}
	for _, w := range ws[3:] {
		if n, err := strconv.Atoi(w); err == nil {
			req.Days = &n
		} else if slices.Contains(roleNames, w) {
			role := api.Role(w)
			req.Role = &role
		} else {
			return errors.New(use)
		}
	}
	var t api.NewToken
	r, err := c.Client.CreateToken(ctx, user, req)
	if err := read(r, err, &t); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "This is shown only once:\n\n  %s\n\n", t.Token)
	if t.Expires != nil {
		fmt.Fprintf(c.Out, "It works until %s\n", stamp(*t.Expires))
	}
	return nil
}

func when(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return stamp(*t)
}

func (c *CLI) showUsers(ctx context.Context) error {
	var us []api.UserStatus
	r, err := c.Client.GetUsers(ctx)
	if err := read(r, err, &us); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "USER\tROLE\tGROUPS\tSECOND FACTOR\tSESSIONS\tLAST SIGN-IN")
		for _, u := range us {
			role, second := "-", "off"
			if u.Role != nil {
				role = string(*u.Role)
			}
			if u.TwoFactor {
				second = "on"
			} else if u.Source != nil {
				second = "by " + *u.Source
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n", u.Name, role, or(ptr(strings.Join(u.Groups, ", ")), "-"), second, u.Sessions, when(u.LastSignIn))
			for _, t := range u.Tokens {
				limit := ""
				if t.Role != nil {
					limit = string(*t.Role)
				}
				fmt.Fprintf(w, "  token %s\t%s\texpires %s\t\t\t%s\n", t.Name, limit, when(t.Expires), when(t.LastUsed))
			}
		}
	})
	return nil
}

func ptr(s string) *string { return &s }

func (c *CLI) showDevices(ctx context.Context, which string) error {
	if which != "" {
		if _, err := conf.Pick(which, []string{"all"}); err != nil {
			return err
		}
	}
	var ds []api.DeviceStatus
	r, err := c.Client.GetDevices(ctx)
	if err := read(r, err, &ds); err != nil {
		return err
	}
	away := 0
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "NAME\tKIND\tSYSTEM\tMAKER\tADDRESSES\tHARDWARE\tINTERFACE\tCONNECTED TO\tUSER\tSEEN")
		for _, d := range ds {
			seen := "now"
			if d.Connected != nil && !*d.Connected {
				if away++; which == "" {
					continue
				}
				seen = when(d.LastSeen)
			}
			kind, system, user := "-", "-", or(d.User, "-")
			if d.Kind != nil {
				kind = string(*d.Kind)
			}
			if d.System != nil {
				system = string(*d.System)
			}
			if d.Source != nil && *d.Source != "device" {
				user += " (" + *d.Source + ")"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", or(d.Name, "-"), kind, system, or(d.Maker, "-"), strings.Join(d.Addresses, ", "), or(d.Mac, "-"), or(d.Interface, "-"), place(d.Link), user, seen)
		}
	})
	if away > 0 && which == "" {
		fmt.Fprintf(c.Out, "%d more were here before: show devices all\n", away)
	}
	return nil
}

func (c *CLI) showDeviceTraffic(ctx context.Context, device string) error {
	if device == "" {
		return errors.New("use: show device-traffic <name, IP address or hardware address>")
	}
	var ds []api.DeviceStatus
	r, err := c.Client.GetDevices(ctx)
	if err := read(r, err, &ds); err != nil {
		return err
	}
	for _, d := range ds {
		if d.Name != nil && strings.EqualFold(*d.Name, device) && len(d.Addresses) > 0 {
			device = or(d.Mac, d.Addresses[0])
			break
		}
	}
	var fs []api.DeviceFlow
	r, err = c.Client.GetDeviceFlows(ctx, &api.GetDeviceFlowsParams{Device: device})
	if err := read(r, err, &fs); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "WITH\tAPP\tPOLICY\tINTERFACE\tRECEIVING\tSENDING\tCONNECTIONS")
		for _, f := range fs {
			app := f.Protocol
			if f.Port != nil {
				app = fmt.Sprintf("%s %d", f.Protocol, *f.Port)
			}
			with := f.Peer
			if f.PeerName != nil {
				with = *f.PeerName + " (" + f.Peer + ")"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", with, or(f.App, app), or(f.Policy, "-"), or(f.Interface, "-"), speed(f.ReceiveBitsPerSecond), speed(f.SendBitsPerSecond), f.Connections)
		}
	})
	return nil
}

func (c *CLI) find(ctx context.Context, ws []string) error {
	what, err := conf.Pick(arg(ws, 0), []string{"devices", "address", "telegram-chats"})
	if err != nil {
		return err
	}
	switch what {
	case "address":
		return c.findAddress(ctx, ws[1:])
	case "telegram-chats":
		return c.findTelegramChats(ctx, arg(ws, 1))
	}
	r, err := c.Client.SearchDevices(ctx)
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Looking. Type show devices in a minute.")
	return nil
}

func (c *CLI) showAudit(ctx context.Context, ws []string) error {
	n := 30
	if count, err := strconv.Atoi(arg(ws, 0)); err == nil {
		if count < 1 || count > 1000 {
			return errors.New("use: show audit [1 to 1000] [search]")
		}
		n, ws = count, ws[1:]
	}
	search, sort := searchText(ws)
	if sort != nil {
		return errors.New("the audit record is always in the order of time")
	}
	var es []api.AuditEntry
	r, err := c.Client.GetAudit(ctx, &api.GetAuditParams{Limit: &n, Search: search})
	if err := read(r, err, &es); err != nil {
		return err
	}
	slices.Reverse(es) // the newest is next to the prompt
	for _, e := range es {
		mark := ""
		if !e.Ok {
			mark = " FAILED"
		}
		who := e.User
		if e.Token != nil {
			who += " (token " + *e.Token + ")"
		}
		fmt.Fprintf(c.Out, "%s  %s from %s: %s%s\n", stamp(e.Time), who, or(e.Address, "console"), e.Action, mark)
		if e.Detail != nil {
			fmt.Fprintf(c.Out, "    %s\n", *e.Detail)
		}
	}
	return nil
}
