package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

func (c *CLI) storage(ctx context.Context) (s []api.StorageStatus, err error) {
	r, err := c.Client.GetStorage(ctx)
	return s, read(r, err, &s)
}

func storageProfiles(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	return c.entryNames(schema.Root.ByJSON("storageProfiles"), c.tree())
}

// orphanedDisks offers the profiles, and then the disks on one that nothing uses.
func orphanedDisks(c *CLI, ws []string) []Option {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	l, err := c.storage(ctx)
	if err != nil {
		return nil
	}
	var out []Option
	for _, p := range l {
		if len(ws) == 0 {
			out = append(out, Option{p.Name, p.Type})
			continue
		}
		for _, d := range p.Disks {
			if len(ws) == 1 && p.Name == ws[0] && !d.InUse {
				out = append(out, Option{d.Id, d.Workload + " " + d.Path})
			}
		}
	}
	return out
}

func (c *CLI) showStorage(ctx context.Context) error {
	l, err := c.storage(ctx)
	if err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "PROFILE\tTYPE\tSTATE\tFREE\tSIZE\tINITIATOR\tMESSAGE")
		for _, p := range l {
			free, total := "-", "-"
			if p.SizeBytes != nil && p.FreeBytes != nil {
				free, total = size(*p.FreeBytes), size(*p.SizeBytes)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, p.Type, p.State, free, total, model.Str(p.Initiator), model.Str(p.Message))
		}
	})
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "PROFILE\tUSED BY\tDISK\tPLACE\tSTATE\tID\tMESSAGE")
		for _, p := range l {
			for _, d := range p.Disks {
				state := "waiting"
				if !d.InUse {
					state = "orphaned"
				} else if d.Ready {
					state = "ready"
				}
				kind := "container "
				if d.Machine {
					kind = "virtual machine "
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, kind+d.Workload, d.Path, model.Str(d.Place), state, d.Id, model.Str(d.Message))
			}
		}
	})
	return nil
}

func (c *CLI) testStorage(ctx context.Context, name string) error {
	l, _ := c.tree()["storageProfiles"].([]any)
	for _, e := range l {
		if m, ok := e.(conf.Tree); ok && m["name"] == name && name != "" {
			b, err := json.Marshal(m)
			if err != nil {
				return err
			}
			var q api.StorageProfile
			if err := json.Unmarshal(b, &q); err != nil {
				return err
			}
			var v struct {
				Ok      bool   `json:"ok"`
				Message string `json:"message"`
			}
			r, err := c.Client.TestStorageProfile(ctx, q)
			if err := read(r, err, &v); err != nil {
				return err
			}
			if !v.Ok {
				return errors.New(v.Message)
			}
			fmt.Fprintln(c.Out, v.Message)
			return nil
		}
	}
	return errors.New("use: test storage-profile <name of a storage profile>")
}

var gbRE = regexp.MustCompile(`^([0-9]{1,5})gb$`)

// installDisk reads [<part>:]<directory>=<profile>[:<folder>] or [:<size>gb].
func installDisk(s string) (api.InstallDisk, bool) {
	where, on, ok := strings.Cut(s, "=")
	part, path, other := strings.Cut(where, ":")
	if !other {
		part, path = "", where
	}
	profile, more, _ := strings.Cut(on, ":")
	d := api.InstallDisk{Path: path, Profile: profile}
	if part != "" {
		d.Part = &part
	}
	if m := gbRE.FindStringSubmatch(more); m != nil {
		n, _ := strconv.Atoi(m[1])
		d.SizeGb = &n
	} else if more != "" {
		d.Folder = &more
	}
	return d, ok && strings.HasPrefix(path, "/") && profile != ""
}
