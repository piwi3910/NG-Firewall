package diag

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Held is a sender that went over the limits of a policy, so the kernel drops
// what it begins.
type Held struct {
	Policy  model.Guarded
	Address netip.Addr // the first of its /64 network, for one on the internet with IPv6
	Until   time.Time
}

// Holding asks the kernel which senders the policies of c block.
func Holding(ctx context.Context, c model.Config) []Held {
	var out []Held
	for _, g := range model.Guards(c) {
		if !g.Blocks() {
			continue
		}
		for _, v4 := range []bool{true, false} {
			args := append(append([]string{"-j", "list", "set"}, strings.Fields(render.Table)...), render.HeldSet(v4, g.Name))
			b, err := exec.CommandContext(ctx, "nft", args...).Output()
			if err != nil {
				continue // the rules are loaded in a moment
			}
			for a, left := range held(b) {
				out = append(out, Held{g, a, time.Now().Add(left).UTC().Truncate(time.Second)})
			}
		}
	}
	return out
}

func held(b []byte) map[netip.Addr]time.Duration {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []struct {
					Elem struct {
						Val     string `json:"val"`
						Expires int    `json:"expires"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	out := map[netip.Addr]time.Duration{}
	if json.Unmarshal(b, &doc) != nil {
		return out
	}
	for _, n := range doc.Nftables {
		if n.Set == nil {
			continue
		}
		for _, e := range n.Set.Elem {
			if a, err := netip.ParseAddr(e.Elem.Val); err == nil {
				out[a] = time.Duration(e.Elem.Expires) * time.Second
			}
		}
	}
	return out
}

// Free lets a sender back.
func Free(ctx context.Context, h Held) error {
	args := append(append([]string{"delete", "element"}, strings.Fields(render.Table)...), render.HeldSet(h.Address.Is4(), h.Policy.Name), "{", h.Address.String(), "}")
	if b, err := exec.CommandContext(ctx, "nft", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("the sender is still blocked: %s", strings.TrimSpace(string(b)))
	}
	return nil
}

// Holds reports whether h is about a.
func (h Held) Holds(a netip.Addr) bool {
	if a == h.Address {
		return true
	}
	p, err := a.Prefix(64)
	return err == nil && a.Is6() && p.Addr() == h.Address
}
