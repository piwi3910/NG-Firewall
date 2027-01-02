package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

func (c *CLI) backup(ctx context.Context, ws []string) error {
	if err := c.files(); err != nil {
		return err
	}
	if len(ws) != 1 {
		return errors.New("use: backup <file>")
	}
	p, err := c.ReadPassword("Password for the file, or nothing if only this firewall has to read its secrets: ")
	if err != nil {
		return err
	}
	if p != "" {
		again, err := c.ReadPassword("Repeat the password: ")
		if err != nil {
			return err
		}
		if again != p {
			return errors.New("the passwords differ")
		}
	}
	var b api.ConfigFile
	r, err := c.Client.BackupConfig(ctx, api.BackupRequest{Password: &p})
	if err := read(r, err, &b); err != nil {
		return err
	}
	f, err := c.openFile(ws[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	_, err = f.WriteString(b.Text)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Saved. In configuration mode, bring it back with: load %s\n", conf.Quote(filepath.Clean(ws[0])))
	return nil
}

func (c *CLI) power(ctx context.Context, what string, ws []string) error {
	if len(ws) > 0 && what == "restart" && strings.HasPrefix("virtual-machine", ws[0]) && ws[0] != "" {
		return c.restartMachine(ctx, ws[1:])
	}
	if len(ws) != 1 || ws[0] != "now" {
		return fmt.Errorf("traffic stops then. To do it, type: %s now", what)
	}
	r, err := c.Client.ControlPower(ctx, api.PowerRequest{Action: api.PowerRequestAction(what)})
	if err := read(r, err, nil); err != nil {
		return err
	}
	if what == "restart" {
		fmt.Fprintln(c.Out, "The firewall restarts")
	} else {
		fmt.Fprintln(c.Out, "The firewall shuts down. Turn it on again at the machine")
	}
	return nil
}
