package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) visitors(ctx context.Context) ([]api.Visitor, error) {
	var vs []api.Visitor
	r, err := c.Client.GetVisitors(ctx)
	return vs, read(r, err, &vs)
}

func (c *CLI) showVisitors(ctx context.Context) error {
	vs, err := c.visitors(ctx)
	if err != nil {
		return err
	}
	if len(vs) == 0 {
		fmt.Fprintln(c.Out, "Nobody signed in to a published server. A policy asks for it with: set policy <policy> sign-in enabled")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "USER\tFROM\tSINCE\tUNTIL\tSIGNED IN WITH\tMAY REACH")
		for _, v := range vs {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", v.User, v.Address, stamp(v.Since), stamp(v.Until), or(v.Source, "password"), strings.Join(v.Servers, ", "))
		}
	})
	return nil
}

func visitorNames(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	seen := map[string]bool{}
	if vs, err := c.visitors(context.Background()); err == nil {
		for _, v := range vs {
			if !seen[v.User] {
				out = append(out, Option{v.User, "from " + v.Address})
			}
			seen[v.User] = true
		}
	}
	return out
}
