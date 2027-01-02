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

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c *CLI) showDhcpOptions(ctx context.Context) error {
	var l []api.KnownDhcpOption
	r, err := c.Client.GetDhcpOptions(ctx)
	if err := read(r, err, &l); err != nil {
		return err
	}
	number := func(n *int) string {
		if n == nil {
			return "-"
		}
		return strconv.Itoa(*n)
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "OPTION\tDHCPV4\tDHCPV6\tMEANING\tVALUE\tEXAMPLE")
		for _, o := range l {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", o.Name, number(o.Code), number(o.CodeIpv6), o.Title, o.Kind, model.Str(o.Example))
		}
	})
	return nil
}

func (c *CLI) bootFiles(ctx context.Context) (api.BootFiles, error) {
	var s api.BootFiles
	r, err := c.Client.GetBootFiles(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showBootFiles(ctx context.Context) error {
	s, err := c.bootFiles(ctx)
	if err != nil {
		return err
	}
	if len(s.Interfaces) == 0 {
		fmt.Fprintln(c.Out, "The TFTP server is off. It answers where a DHCP server sends devices to it, such as with: set dhcp <interface> boot uefi <file>")
	} else {
		fmt.Fprintf(c.Out, "The TFTP server answers on %s\n", strings.Join(s.Interfaces, ", "))
	}
	if len(s.Files) == 0 {
		fmt.Fprintln(c.Out, "It has no files. Add one with: boot-file add <file>")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "FILE\tSIZE\tCHANGED")
		for _, f := range s.Files {
			fmt.Fprintf(w, "%s\t%s\t%s\n", f.Name, size(f.Size), stamp(f.Changed))
		}
	})
	return nil
}

func (c *CLI) bootFile(ctx context.Context, ws []string) error {
	usage := errors.New("use: boot-file add <file> [name], or boot-file delete <name>")
	op, err := conf.Pick(arg(ws, 0), []string{"add", "delete"})
	if err != nil || len(ws) < 2 || len(ws) > 3 || op == "delete" && len(ws) > 2 {
		return usage
	}
	if op == "delete" {
		r, err := c.Client.DeleteBootFile(ctx, &api.DeleteBootFileParams{Name: ws[1]})
		return read(r, err, nil)
	}
	f, err := c.openFile(ws[1], os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	name := filepath.Base(ws[1])
	if len(ws) == 3 {
		name = ws[2]
	}
	r, err := c.Client.UploadBootFileWithBody(ctx, &api.UploadBootFileParams{Name: name}, "application/octet-stream", f)
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Devices can get it as %s\n", name)
	return nil
}

func (c *CLI) bootFileNames(ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	s, err := c.bootFiles(context.Background())
	if err != nil {
		return nil
	}
	out := make([]Option, len(s.Files))
	for i, f := range s.Files {
		out[i] = Option{f.Name, size(f.Size)}
	}
	return out
}
