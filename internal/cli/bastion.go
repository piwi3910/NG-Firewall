package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

func (c *CLI) bastion(ctx context.Context) (api.BastionStatus, error) {
	var s api.BastionStatus
	r, err := c.Client.GetBastionStatus(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showBastion(ctx context.Context) error {
	s, err := c.bastion(ctx)
	if err != nil {
		return err
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "The SSH bastion is off. Turn it on with: set bastion enabled from <zone>")
		if s.PublicKey == nil {
			return nil
		}
		fmt.Fprintln(c.Out, "Its servers on the SSL VPN portal work without it.")
	} else if !s.Running {
		fmt.Fprintln(c.Out, "FAULT: the SSH bastion does not answer")
	}
	fmt.Fprintf(c.Out, "Fingerprint for users: %s\nKey for authorized_keys on servers:\n  %s\nAuthority for TrustedUserCAKeys on servers:\n  %s\n\n", or(s.Fingerprint, "-"), or(s.PublicKey, "-"), or(s.Authority, "-"))
	if s.Requests != nil && len(*s.Requests) > 0 {
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "WAITS FOR APPROVAL\tUSER\tFROM\tSERVER\tKIND\tASKED\tCOMMAND")
			for _, x := range *s.Requests {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Id, x.User, x.Address, x.Server, x.Kind, stamp(x.Asked), or(x.Command, ""))
			}
		})
		fmt.Fprintln(c.Out)
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SESSION\tUSER\tFROM\tSERVER\tKIND\tSTARTED\tRECORDED\tWITH")
		for _, x := range s.Sessions {
			recorded := "no"
			if x.Recorded {
				recorded = "yes"
			}
			with := "SSH"
			if x.Portal != nil && *x.Portal {
				with = "portal"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Id, x.User, x.Address, x.Server, x.Kind, stamp(x.Started), recorded, with)
		}
	})
	if len(s.HostKeys) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "SERVER\tADDRESS\tREMEMBERED KEY")
			for _, k := range s.HostKeys {
				fmt.Fprintf(w, "%s\t%s\t%s\n", k.Server, k.Address, k.Fingerprint)
			}
		})
	}
	return nil
}

func (c *CLI) showRecordings(ctx context.Context) error {
	var rs []api.SshRecording
	r, err := c.Client.GetSshRecordings(ctx)
	if err := read(r, err, &rs); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "RECORDING\tUSER\tFROM\tSERVER\tSTARTED\tLENGTH\tSIZE\tCOMMAND")
		for _, x := range rs {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Id, x.User, x.Address, x.Server, stamp(x.Started), time.Duration(x.Seconds)*time.Second, size(x.Size), or(x.Command, ""))
		}
	})
	return nil
}

func (c *CLI) saveRecording(ctx context.Context, ws []string) error {
	if err := c.files(); err != nil {
		return err
	}
	if len(ws) != 2 {
		return errors.New("use: save-recording <recording> <file>")
	}
	r, err := c.Client.GetSshRecording(ctx, ws[0], nil)
	if err != nil || r.StatusCode != 200 {
		return read(r, err, nil)
	}
	defer r.Body.Close()
	f, err := c.openFile(ws[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r.Body)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Saved. Play it with: asciinema play %s\n", conf.Quote(filepath.Clean(ws[1])))
	return nil
}

// decideSSH approves or denies an SSH session that waits.
func (c *CLI) decideSSH(ctx context.Context, ws []string) error {
	const use = "use: ssh-request approve <request> [minutes], or ssh-request deny <request>"
	what, err := conf.Pick(arg(ws, 0), []string{"approve", "deny"})
	if err != nil || len(ws) < 2 || len(ws) > 3 || len(ws) == 3 && what == "deny" {
		return errors.New(use)
	}
	d := api.SshDecision{Approve: what == "approve"}
	if len(ws) == 3 {
		n, err := strconv.Atoi(ws[2])
		if err != nil {
			return errors.New(use)
		}
		d.Minutes = &n
	}
	r, err := c.Client.DecideSshRequest(ctx, ws[1], d)
	return read(r, err, nil)
}

var sshRequests = bastionOptions(func(s api.BastionStatus) []Option {
	var out []Option
	if s.Requests != nil {
		for _, x := range *s.Requests {
			out = append(out, Option{x.Id, x.User + " on " + x.Server})
		}
	}
	return out
})

var requestCommands = []command{
	{word: "approve", help: "Let the session start. Add minutes to let the user come back for so long", args: sshRequests},
	{word: "deny", help: "Refuse the session", args: sshRequests},
}

func (c *CLI) clear(ctx context.Context, ws []string) error {
	const use = "use: clear connections, clear decryption, clear ssh-session <session>, clear ssh-host-key <server>, clear guest <hardware address>, clear visitor <user>, clear dns-find <device> [domain], clear container-data <name>, or clear storage-disk <profile> <id>"
	what, err := conf.Pick(arg(ws, 0), []string{"connections", "decryption", "ssh-session", "ssh-host-key", "container-data", "guest", "dns-find", "visitor", "storage-disk"})
	if err != nil {
		return errors.New(use)
	}
	if what == "connections" {
		r, err := c.Client.ClearConnections(ctx)
		return read(r, err, nil)
	}
	if what == "decryption" {
		r, err := c.Client.ForgetRefusals(ctx)
		return read(r, err, nil)
	}
	if what == "dns-find" && len(ws) == 3 {
		r, err := c.Client.DeleteDnsFind(ctx, &api.DeleteDnsFindParams{Device: ws[1], Domain: &ws[2]})
		return read(r, err, nil)
	}
	if what == "storage-disk" && len(ws) == 3 {
		r, err := c.Client.DeleteStorageDisk(ctx, ws[1], ws[2])
		return read(r, err, nil)
	}
	if len(ws) != 2 || what == "storage-disk" {
		return errors.New(use)
	}
	if what == "dns-find" {
		r, err := c.Client.DeleteDnsFind(ctx, &api.DeleteDnsFindParams{Device: ws[1]})
		return read(r, err, nil)
	}
	if what == "ssh-session" {
		r, err := c.Client.EndSshSession(ctx, ws[1])
		return read(r, err, nil)
	}
	if what == "guest" {
		r, err := c.Client.EndGuest(ctx, ws[1])
		return read(r, err, nil)
	}
	if what == "visitor" {
		r, err := c.Client.EndVisitor(ctx, ws[1])
		return read(r, err, nil)
	}
	if what == "container-data" {
		name, part, ok := strings.Cut(ws[1], "/")
		q := api.DeleteContainerDataParams{}
		if ok {
			q.Part = &part
		}
		r, err := c.Client.DeleteContainerData(ctx, name, &q)
		return read(r, err, nil)
	}
	r, err := c.Client.ForgetSshHostKey(ctx, ws[1])
	return read(r, err, nil)
}

func bastionOptions(pick func(api.BastionStatus) []Option) func(*CLI, []string) []Option {
	return func(c *CLI, ws []string) []Option {
		if len(ws) > 0 {
			return nil
		}
		s, err := c.bastion(context.Background())
		if err != nil {
			return nil
		}
		return pick(s)
	}
}

var clearCommands = []command{
	{word: "guest", help: "Sign a guest device out", args: guestDevices},
	{word: "visitor", help: "Sign a visitor of published servers out", args: visitorNames},
	leaf("connections", "End all tracked connections"),
	leaf("decryption", "Try again to decrypt what refused it"),
	{word: "container-data", help: "Delete orphaned data of a container or virtual machine for good", args: dataArg},
	{word: "storage-disk", help: "Delete an orphaned disk on a storage profile for good, with its data on the storage system", args: orphanedDisks},
	{word: "dns-find", help: "Forget a device with suspicious DNS questions, and answer its domain again", args: dnsFinds},
	{word: "ssh-session", help: "End a session of the SSH bastion", args: bastionOptions(func(s api.BastionStatus) []Option {
		var out []Option
		for _, x := range s.Sessions {
			out = append(out, Option{x.Id, x.User + " on " + x.Server})
		}
		return out
	})},
	{word: "ssh-host-key", help: "Forget the key of an SSH server that was installed again", args: bastionOptions(func(s api.BastionStatus) []Option {
		var out []Option
		for _, x := range s.HostKeys {
			out = append(out, Option{x.Server, x.Fingerprint})
		}
		return out
	})},
}
