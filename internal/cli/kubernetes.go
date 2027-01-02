package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// showKubernetes tells what the operators in the clusters said last.
func (c *CLI) showKubernetes(ctx context.Context) error {
	var all []api.KubernetesStatus
	r, err := c.Client.GetKubernetesClusters(ctx)
	if err := read(r, err, &all); err != nil {
		return err
	}
	var clusters []api.KubernetesStatus
	services, routes := 0, 0
	for _, k := range all {
		if k.Name != model.OwnCluster {
			clusters = append(clusters, k)
			services += len(k.Services)
			routes += len(k.Routes)
		}
	}
	if len(clusters) == 0 {
		fmt.Fprintln(c.Out, "There are no Kubernetes clusters. Add one with: set kubernetes-cluster")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CLUSTER\tOPERATOR\tHEARD\tSERVICES\tROUTES")
		for _, k := range clusters {
			state, heard := "not connected yet", ""
			if k.Updated != nil {
				state, heard = "not heard", k.Updated.Local().Format(time.DateTime)
			}
			if k.Connected {
				state = "connected"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\n", k.Name, state, heard, len(k.Services), len(k.Routes))
		}
	})
	for _, k := range clusters {
		if n := model.Int(k.LeftOut); n > 0 {
			fmt.Fprintf(c.Out, "%d addresses of %s are not in its zone and are not used.\n", n, k.Name)
		}
	}
	if services > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "CLUSTER\tSERVICE\tPORT\tREADY PODS\tWAYS")
			for _, k := range clusters {
				for _, s := range k.Services {
					for _, p := range s.Ports {
						port := strconv.Itoa(p.Port)
						if n := model.Str(p.Name); n != "" {
							port += " " + n
						}
						fmt.Fprintf(w, "%s\t%s/%s\t%s\t%d\t%s\n", k.Name, model.Str(s.Namespace), s.Name, port, p.Ready, strings.Join(model.List(p.Reach), ", "))
					}
				}
			}
		})
	}
	if routes > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "CLUSTER\tWEBSITE\tASKED BY\tREVERSE PROXY\tSTATE")
			for _, k := range clusters {
				for _, x := range k.Routes {
					state := "published"
					if !x.Accepted {
						state = "refused"
					}
					if m := model.Str(x.Message); m != "" {
						state = m
					}
					fmt.Fprintf(w, "%s\t%s%s\t%s %s/%s\t%s\t%s\n", k.Name, cmp.Or(model.Str(x.Host), "any name"), x.Path, x.Kind, x.Namespace, x.Name, model.Str(x.ReverseProxy), state)
				}
			}
		})
	}
	return nil
}
