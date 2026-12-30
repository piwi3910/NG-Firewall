package system

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/render"
)

// Counters returns the packets of the named counters in the loaded rules.
func Counters(ctx context.Context) (map[string]int64, error) {
	b, err := run(ctx, "", "nft", append([]string{"-j", "list", "counters", "table"}, strings.Fields(render.Table)...)...)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string
				Packets int64
			}
		}
	}
	if err := json.Unmarshal([]byte(b), &doc); err != nil {
		return nil, fmt.Errorf("reading counters: %w", err)
	}
	out := map[string]int64{}
	for _, e := range doc.Nftables {
		if e.Counter != nil {
			out[e.Counter.Name] = e.Counter.Packets
		}
	}
	return out, nil
}
