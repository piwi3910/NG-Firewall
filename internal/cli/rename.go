package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// named reads words such as address nas or sdwan site branch. It returns the
// collection as the API names it, the entry and the other words.
func named(ws []string) (collection, name string, rest []string, err error) {
	n := schema.Root
	var path []string
	for i, w := range ws {
		if n, err = conf.Child(n, w); err != nil {
			return "", "", nil, err
		}
		path = append(path, n.JSON)
		if n.Kind == schema.Collection {
			if i+1 == len(ws) {
				return "", "", nil, fmt.Errorf("say which %s", n.Name)
			}
			return strings.Join(path, "."), ws[i+1], ws[i+2:], nil
		}
		if n.Kind != schema.Object {
			break
		}
	}
	return "", "", nil, errors.New("name an entry, such as address nas")
}

func (c *CLI) rename(ctx context.Context, ws []string) error {
	coll, from, rest, err := named(ws)
	if err != nil {
		return err
	}
	if len(rest) == 2 && rest[0] == "to" {
		rest = rest[1:]
	}
	if len(rest) != 1 {
		return errors.New("use: rename address <name> to <new name>")
	}
	if err := c.load(ctx); err != nil {
		return err
	}
	var d api.Draft
	r, err := c.Client.RenameEntry(ctx, api.RenameRequest{Revision: c.draft.Revision, Collection: coll, From: from, To: rest[0]})
	if err := read(r, err, &d); err != nil {
		return err
	}
	return c.keep(d)
}

func (c *CLI) replace(ctx context.Context, ws []string) error {
	coll, name, rest, err := named(ws)
	if err != nil {
		return err
	}
	if len(rest) == 2 && rest[0] == "with" {
		rest = rest[1:]
	}
	if len(rest) != 1 {
		return errors.New("use: replace address <name> with <another one>")
	}
	if err := c.load(ctx); err != nil {
		return err
	}
	var d api.Draft
	r, err := c.Client.ReplaceEntry(ctx, api.ReplaceRequest{Revision: c.draft.Revision, Collection: coll, Name: name, With: rest[0]})
	if err := read(r, err, &d); err != nil {
		return err
	}
	return c.keep(d)
}

func (c *CLI) references(ctx context.Context, ws []string) error {
	coll, name, rest, err := named(ws)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errors.New("use: references address <name>")
	}
	var l []api.Reference
	r, err := c.Client.GetReferences(ctx, &api.GetReferencesParams{Collection: coll, Name: name})
	if err := read(r, err, &l); err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "Nothing in the draft uses it")
	}
	for _, x := range l {
		fmt.Fprintln(c.Out, conf.PathWords(x.Path))
	}
	return nil
}

// renameOptions offers collections, then their entries.
func (c *CLI) renameOptions(ws []string) []Option {
	n, at := schema.Root, c.tree()
	for i, w := range ws {
		x, err := conf.Child(n, w)
		if err != nil {
			return nil
		}
		if x.Kind == schema.Collection {
			if i == len(ws)-1 {
				return c.entryNames(x, at)
			}
			return nil
		}
		at, _ = at[x.JSON].(conf.Tree)
		n = x
	}
	var out []Option
	for _, x := range n.Shown() {
		if x.Kind == schema.Collection || x.Kind == schema.Object {
			out = append(out, Option{x.Name, x.Description})
		}
	}
	return out
}
