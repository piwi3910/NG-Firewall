package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

const controllerUse = "use: controller scan <name>, controller apply <name> all|<changes>, controller port <name> <switch> <port> <vlan>, controller wifi <name> <network> <vlan>, controller interface <name> <interface> on|off, controller reboot <name> [<device>]"

func controllerNames(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	return c.entryNames(schema.Root.ByJSON("controllers"), c.tree())
}

var controllerCommands = []command{
	{word: "scan", help: "List the settings that do not fit this firewall", args: controllerNames},
	{word: "apply", help: "Change what the scan found", args: func(c *CLI, ws []string) []Option {
		if len(ws) == 0 {
			return controllerNames(c, ws)
		}
		return []Option{{"all", "Everything that is safe to change and that you did not leave out"}, {"<change>", "From controller scan. Several are possible"}}
	}},
	{word: "port", help: "Put a port of a switch into a VLAN, at once", args: func(c *CLI, ws []string) []Option {
		return [][]Option{controllerNames(c, ws), {{"<switch>", "Name or hardware address, from show controllers"}}, {{"<port>", "Port of the switch"}}, {{"<vlan>", "VLAN number, or 0 for the network without one"}}, nil}[min(len(ws), 4)]
	}},
	{word: "wifi", help: "Put a Wi-Fi network into a VLAN, at once", args: func(c *CLI, ws []string) []Option {
		return [][]Option{controllerNames(c, ws), {{"<network>", "Name of the Wi-Fi network"}}, {{"<vlan>", "VLAN number, or 0 for the network without one"}}, nil}[min(len(ws), 3)]
	}},
	{word: "interface", help: "Turn an interface of a device on or off, at once", args: func(c *CLI, ws []string) []Option {
		return [][]Option{controllerNames(c, ws), {{"<interface>", "Name or ID, from show controllers"}}, {{"on", "Turn it on"}, {"off", "Turn it off"}}, nil}[min(len(ws), 3)]
	}},
	{word: "reboot", help: "Restart a switch, access point or router, at once", args: func(c *CLI, ws []string) []Option {
		return [][]Option{controllerNames(c, ws), {{"<device>", "Name or hardware address. Not needed if there is only one"}}, nil}[min(len(ws), 2)]
	}},
}

func (c *CLI) controllers(ctx context.Context) ([]api.ControllerStatus, error) {
	var s []api.ControllerStatus
	r, err := c.Client.GetControllers(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showControllers(ctx context.Context) error {
	all, err := c.controllers(ctx)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		fmt.Fprintln(c.Out, "No controller is set up. Add one with: set controller <name> type unifi address <address>")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CONTROLLER\tSTATE\tPRODUCT\tDEVICES\tPROBLEM")
		for _, s := range all {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", s.Name, s.State, or(model.Ptr(strings.TrimSpace(model.Str(s.Product)+" "+model.Str(s.Version))), "-"), s.Devices, model.Str(s.Error))
		}
	})
	if !slices.ContainsFunc(all, func(s api.ControllerStatus) bool { return len(s.Equipment)+len(s.Wifi) > 0 }) {
		return nil
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "EQUIPMENT\tKIND\tHARDWARE\tADDRESS\tSTATE\tPORT\tCONNECTED\tVLAN")
		for _, s := range all {
			for _, e := range s.Equipment {
				up := "connected"
				if !e.Up {
					up = "not connected"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t\t\t\n", e.Name, e.Kind, e.Mac, or(e.Address, "-"), up)
				for _, p := range e.Ports {
					vlan, link := "", "no"
					if p.Up {
						link = "yes"
					}
					if p.Vlan != nil {
						vlan = strconv.Itoa(*p.Vlan)
					}
					if model.Bool(p.Uplink) {
						vlan = "all, to other equipment"
					}
					fmt.Fprintf(w, "\t\t\t\t\t%s\t%s\t%s\n", p.Id, link, vlan)
				}
			}
			for _, x := range s.Wifi {
				vlan := strconv.Itoa(x.Vlan)
				if model.Bool(x.Fixed) {
					vlan = "-"
				}
				fmt.Fprintf(w, "Wi-Fi %s\t\t\t\t\t\t\t%s\n", x.Name, vlan)
			}
		}
	})
	if !slices.ContainsFunc(all, func(s api.ControllerStatus) bool { return len(s.Interfaces) > 0 }) {
		return nil
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "INTERFACE\tKIND\tDEVICE\tSTATE\tCONNECTED\tID")
		for _, s := range all {
			for _, i := range s.Interfaces {
				device := s.Name
				for _, e := range s.Equipment {
					if e.Mac == model.Str(i.Equipment) {
						device = e.Name
					}
				}
				state, link := "on", "-"
				if !i.Enabled {
					state = "off"
				}
				if model.Bool(i.Waiting) {
					state += ", will change, " + model.Str(i.SwitchedBy)
				} else if i.SwitchedBy != nil {
					state += ", by " + *i.SwitchedBy
				} else if i.Locked != nil {
					state += ", always"
				}
				if i.Up != nil {
					link = map[bool]string{true: "yes", false: "no"}[*i.Up]
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", i.Name, i.Kind, device, state, link, i.Id)
			}
		}
	})
	return nil
}

func (c *CLI) scanController(ctx context.Context, name string) (api.ControllerScan, error) {
	var s api.ControllerScan
	r, err := c.Client.ScanController(ctx, name)
	return s, read(r, err, &s)
}

func (c *CLI) controller(ctx context.Context, ws []string) error {
	do, err := conf.Pick(arg(ws, 0), words(controllerCommands))
	if err != nil || len(ws) < 2 {
		return errors.New(controllerUse)
	}
	name, rest := ws[1], ws[2:]
	switch {
	case do == "scan" && len(rest) == 0:
		s, err := c.scanController(ctx, name)
		if err != nil {
			return err
		}
		if !s.Trusted {
			fmt.Fprintf(c.Out, "Its certificate is not known yet. The password was not sent.\nFingerprint (SHA-256): %s\nIf this is your controller, type in configuration mode: set controller %s certificate %s\n", model.Str(s.Certificate), name, model.Str(s.Certificate))
			return nil
		}
		fmt.Fprintf(c.Out, "%s %s. Switches and access points: %d. Connected devices: %d\n", model.Str(s.Product), model.Str(s.Version), model.Int(s.Equipment), model.Int(s.Devices))
		if len(s.Findings) == 0 {
			fmt.Fprintln(c.Out, "Everything fits this firewall.")
			return nil
		}
		for _, f := range s.Findings {
			mark, then := " ", "Then"
			switch {
			case f.Advised:
				mark = "*"
			case !f.Change:
				mark, then = "-", "To do by hand"
			}
			fmt.Fprintf(c.Out, "\n%s %s: %s\n    Now: %s. %s: %s\n    %s\n", mark, f.Id, f.Title, f.Now, then, f.Wanted, f.Why)
			if f.Risk != nil {
				fmt.Fprintf(c.Out, "    Careful: %s\n", *f.Risk)
			}
		}
		fmt.Fprintf(c.Out, "\nTo change those with *, type: controller apply %s all\nOr name the ones you want. To always leave one out: set controller %s skip <change>\n", name, name)
		return nil
	case do == "apply" && len(rest) > 0:
		s, err := c.scanController(ctx, name)
		if err != nil {
			return err
		}
		if !s.Trusted {
			return fmt.Errorf("its certificate is not accepted yet. Type: controller scan %s", name)
		}
		var ids []string
		all := len(rest) == 1 && rest[0] == "all"
		for _, f := range s.Findings {
			if f.Change && (all && f.Advised || slices.Contains(rest, f.Id)) {
				ids = append(ids, f.Id)
			}
		}
		if !all {
			for _, id := range rest {
				if !slices.Contains(ids, id) {
					return fmt.Errorf("the scan has no change %q", id)
				}
			}
		}
		if len(ids) == 0 {
			fmt.Fprintln(c.Out, "There is nothing to change.")
			return nil
		}
		var done []api.ControllerResult
		r, err := c.Client.ChangeController(ctx, name, api.ControllerChanges{Changes: ids})
		if err := read(r, err, &done); err != nil {
			return err
		}
		draft := false
		for _, d := range done {
			if d.Done {
				fmt.Fprintf(c.Out, "Changed: %s\n", d.Title)
				draft = draft || strings.HasPrefix(d.Id, "firewall-")
			} else {
				fmt.Fprintf(c.Out, "FAILED: %s: %s\n", d.Title, model.Str(d.Error))
			}
		}
		if draft {
			fmt.Fprintln(c.Out, "The changes on this firewall are in the draft. Commit them in configuration mode.")
		}
		return nil
	case do == "interface" && len(rest) == 2 && (rest[1] == "on" || rest[1] == "off"):
		r, err := c.Client.SwitchControllerInterface(ctx, name, api.SwitchControllerInterfaceJSONRequestBody{Interface: rest[0], Enabled: rest[1] == "on"})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "Changed.")
		return nil
	case do == "reboot" && len(rest) < 2:
		var body api.RebootControllerDeviceJSONRequestBody
		if len(rest) == 1 {
			body.Device = &rest[0]
		}
		r, err := c.Client.RebootControllerDevice(ctx, name, body)
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "It restarts.")
		return nil
	case do == "port" && len(rest) == 3, do == "wifi" && len(rest) == 2:
		vlan, err := strconv.Atoi(rest[len(rest)-1])
		if err != nil {
			return errors.New(controllerUse)
		}
		all, err := c.controllers(ctx)
		if err != nil {
			return err
		}
		what := rest[0]
		for _, s := range all {
			if s.Name != name {
				continue
			}
			for _, e := range s.Equipment {
				if do == "port" && e.Name == what {
					what = e.Mac
				}
			}
			for _, x := range s.Wifi {
				if do == "wifi" && x.Name == what {
					what = x.Id
				}
			}
		}
		if do == "port" {
			r, err := c.Client.SetSwitchPort(ctx, name, api.SetSwitchPortJSONRequestBody{Equipment: what, Port: rest[1], Vlan: vlan})
			err = read(r, err, nil)
			if err != nil {
				return err
			}
		} else {
			r, err := c.Client.SetWifiNetwork(ctx, name, api.SetWifiNetworkJSONRequestBody{Wifi: what, Vlan: vlan})
			if err := read(r, err, nil); err != nil {
				return err
			}
		}
		fmt.Fprintln(c.Out, "Changed.")
		return nil
	}
	return errors.New(controllerUse)
}

// place tells where a device is connected.
func place(l *api.DeviceLink) string {
	if l == nil {
		return "-"
	}
	out := or(l.Equipment, l.Controller)
	if l.Port != nil {
		out += " port " + *l.Port
	}
	if l.Wifi != nil {
		out += " Wi-Fi " + *l.Wifi
	}
	return out
}
