package cli

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

func (c *CLI) showCapabilities(ctx context.Context) error {
	var s api.Capabilities
	r, err := c.Client.GetCapabilities(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CAPABILITY\tAVAILABLE\tFOUND")
		for _, x := range s.Capabilities {
			if x.Available {
				fmt.Fprintf(w, "%s\tyes\t%s\n", x.Title, strings.Join(x.Found, ", "))
			} else {
				fmt.Fprintf(w, "%s\tno\t%s\n", x.Title, or(x.Reason, ""))
			}
		}
	})
	c.sayMissing(&s.Missing)
	return nil
}

// sayMissing names settings that stay but have no effect on this machine.
func (c *CLI) sayMissing(l *[]api.Problem) {
	if l == nil || len(*l) == 0 {
		return
	}
	fmt.Fprintln(c.Out, "These settings have no effect until the hardware is there:")
	for _, p := range *l {
		fmt.Fprintf(c.Out, "  %s: %s\n", conf.PathWords(p.Path), p.Message)
	}
}

// needed returns the capability that a value of a setting is for, or nothing.
func needed(n *schema.Node, value string) api.CapabilityName {
	is := func(name, sibling string) bool { return n.JSON == name && slices.Contains(n.Enum, sibling) }
	switch {
	case value == "mobile" && is("type", "ethernet"):
		return api.CapabilityNameMobile
	case value == "wifi" && is("type", "ethernet"):
		return api.CapabilityNameWifi
	case value == "usb" && is("connection", "network"):
		return api.CapabilityNameUps
	case is("type", "gps") && (value == "gps" || value == "pulse" || value == "clock"):
		return api.CapabilityName(value)
	}
	return ""
}

// possible reports whether to offer a value. What the firewall does not tell is offered.
func (c *CLI) possible(n *schema.Node, value string) bool {
	name := needed(n, value)
	if name == "" {
		return true
	}
	if time.Since(c.asked) > 5*time.Second {
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		var s api.Capabilities
		r, err := c.Client.GetCapabilities(ctx)
		if read(r, err, &s) != nil {
			s.Capabilities = nil
		}
		c.can, c.asked = s.Capabilities, time.Now()
	}
	return !slices.ContainsFunc(c.can, func(x api.Capability) bool { return x.Name == name && !x.Available })
}
