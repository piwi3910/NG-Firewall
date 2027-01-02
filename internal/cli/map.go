package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// networkTree prints the equipment below the ports of the firewall.
func networkTree(w io.Writer, m api.NetworkMap) {
	fmt.Fprintln(w, "WHAT\tFROM PORT\tTO PORT\tKIND\tMODEL\tADDRESS\tDEVICES")
	var below func(above, root string, depth int)
	line := func(e api.MapEquipment, depth int) {
		from, name := model.Str(e.AbovePort), e.Name
		if model.Bool(e.Wireless) {
			from = "wireless"
		}
		if !e.Up {
			name += " (down)"
		}
		if !e.Sure && depth == 1 {
			from = "not known"
		}
		fmt.Fprintf(w, "%s%s\t%s\t%s\t%s\t%s\t%s\t%d\n", strings.Repeat("  ", depth), name, from, model.Str(e.Port), e.Kind, model.Str(e.Model), model.Str(e.Address), len(e.Devices))
	}
	below = func(above, root string, depth int) {
		for _, e := range m.Equipment {
			if model.Str(e.Above) == above && (above != "" || model.Str(e.Root) == root) {
				line(e, depth)
				below(e.Id, root, depth+1)
			}
		}
	}
	for _, p := range m.Ports {
		state := ""
		if !p.Up {
			state = " (down)"
		}
		fmt.Fprintf(w, "%s%s\t\t\tport of this firewall\t\t\t\n", p.Port, state)
		below("", p.Port, 1)
	}
	if slices.ContainsFunc(m.Equipment, func(e api.MapEquipment) bool { return model.Str(e.Root) == "" }) {
		fmt.Fprintln(w, "Port of this firewall not known\t\t\t\t\t\t")
		below("", "", 1)
	}
}
