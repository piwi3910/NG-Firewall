package decrypt

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os/exec"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"
)

// chooser finds the policy of connections whose policy depends on the app.
type chooser struct {
	Settings
	catalog *apps.Catalog // nil while no policy is about apps
	match   []map[string]bool
	gateway *gateway
}

func newChooser(s Settings) *chooser {
	c := &chooser{Settings: s, gateway: newGateway(s.AiGateway)}
	if s.Apps == nil {
		return c
	}
	c.catalog = apps.New(s.Apps)
	for _, p := range s.Policies {
		m := map[string]bool{}
		found, err := c.catalog.Match(p.Apps)
		if err != nil {
			slog.Error("a policy matches nothing", "policy", p.Name, "error", err)
		}
		for _, i := range found {
			m[c.catalog.Apps[i].Name] = true
		}
		c.match = append(c.match, m)
	}
	return c
}

// candidates returns the policies that match a connection in all but the app,
// in order.
func (c *chooser) candidates(m ctmark.Marks) []int {
	var out []int
	for i, p := range c.Policies {
		if m.Has(p.Label) {
			out = append(out, i)
		}
	}
	return out
}

// app finds the app from the first data of a client. With wait it reads on
// until that is clear, and returns all that was read.
func (c *chooser) app(client io.Reader, first []byte, port uint16, wait bool) (apps.Result, []byte) {
	f := c.catalog.NewFlow(apps.TCP, port)
	r, ok := f.Add(true, 0, first)
	for !ok && wait {
		b := make([]byte, 4096)
		n, err := client.Read(b)
		if n > 0 {
			r, ok = f.Add(true, uint32(len(first)), b[:n])
			first = append(first, b[:n]...)
		}
		if err != nil {
			break
		}
	}
	if !ok {
		return apps.Result{App: apps.Unknown}, first
	}
	return r, first
}

// choose returns the first policy that is about app or about all of them.
// Without one the connection is denied, as everywhere.
func choose(c *chooser, candidates []int, app string) *Policy {
	for _, i := range candidates {
		if p := &c.Policies[i]; len(p.Apps) == 0 || c.match[i][app] {
			return p
		}
	}
	return &Policy{Action: api.PolicyActionDeny, Log: true}
}

// learn adds the source to the kernel's list of a policy that remembers them.
func (p *Policy) learn(ctx context.Context, source netip.Addr) {
	set := p.Learn4
	if source.Is6() {
		set = p.Learn6
	}
	if set == "" {
		return
	}
	// Again, so that its time starts anew.
	e := " element " + set + " { " + source.String() + " }; "
	if out, err := exec.CommandContext(ctx, "nft", "add"+e+"delete"+e+"add"+e).CombinedOutput(); err != nil {
		slog.Error("cannot remember a source", "policy", p.Name, "error", err, "output", string(out))
	}
}
