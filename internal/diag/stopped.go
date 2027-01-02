package diag

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Refuse keeps connections that were ended from going on.
func Refuse(ctx context.Context, l []Tracked) error {
	var v4, v6 []string
	for _, t := range l {
		if t.Protocol != "tcp" && t.Protocol != "udp" {
			continue
		}
		e := fmt.Sprintf("%s . %s . %s . %d . %d", t.Source, t.Dest, t.Protocol, t.SrcPort, t.DstPort)
		if t.Source.Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	var b strings.Builder
	for _, x := range []struct {
		v4 bool
		l  []string
	}{{true, v4}, {false, v6}} {
		if len(x.l) > 0 {
			fmt.Fprintf(&b, "add element %s %s { %s }\n", render.Table, render.StoppedSet(x.v4), strings.Join(x.l, ", "))
		}
	}
	if b.Len() == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("refusing ended connections: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
