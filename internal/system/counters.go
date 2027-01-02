package system

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Counters returns the packets of the named counters in the loaded rules.
func Counters(ctx context.Context) (map[string]int64, error) {
	all, err := Counts(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for name, n := range all {
		out[name] = n.Packets
	}
	return out, nil
}

// Count is what a counter in the rules has seen.
type Count struct{ Packets, Bytes int64 }

// Counts returns the named counters in the loaded rules.
func Counts(ctx context.Context) (map[string]Count, error) {
	b, err := run(ctx, "", "nft", append([]string{"-j", "list", "counters", "table"}, strings.Fields(render.Table)...)...)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name string
				Count
			}
		}
	}
	if err := json.Unmarshal([]byte(b), &doc); err != nil {
		return nil, fmt.Errorf("reading counters: %w", err)
	}
	out := map[string]Count{}
	for _, e := range doc.Nftables {
		if e.Counter != nil {
			out[e.Counter.Name] = e.Counter.Count
		}
	}
	return out, nil
}
