package central

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// usesFor is how long the answer of a firewall is good enough to look at.
const usesFor = 30 * time.Second

// usesOf is what a firewall said about the addresses it uses.
type usesOf struct {
	at   time.Time
	list []api.AddressUse
}

func (s *server) askUses(ctx context.Context, l *link) bool {
	var list []api.AddressUse
	if err := l.ask(ctx, "GET", "/addresses", nil, &list); err != nil {
		slog.Info("a firewall did not say which addresses it uses", "name", l.name, "error", err)
		return false
	}
	for i := range list {
		list[i].Firewall = &l.name
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uses[l.name] = usesOf{time.Now(), list}
	return true
}

// AddressUses lists the addresses that the managed firewalls use, the last known
// ones for a firewall that is away. missing says by name which firewalls could
// not be asked. With fresh, all are asked again.
func (m *Manager) AddressUses(ctx context.Context, fresh bool) (uses []api.AddressUse, missing map[string]string) {
	missing = map[string]string{}
	c := m.engine.View()
	if !model.IsServer(c) {
		return nil, missing
	}
	s, _ := m.parts()
	if s == nil {
		return nil, map[string]string{"": "This firewall is not managing the others now, so what they use is not known here"}
	}
	var wg sync.WaitGroup
	asked := map[string]*bool{}
	for _, f := range model.List(model.Central(c).Firewalls) {
		if model.Bool(f.Disabled) {
			continue
		}
		ok := new(bool)
		asked[f.Name] = ok
		s.mu.Lock()
		l, old := s.links[f.Name], s.uses[f.Name]
		s.mu.Unlock()
		if *ok = l != nil && !fresh && time.Since(old.at) < usesFor; !*ok && l != nil {
			wg.Go(func() { *ok = s.askUses(ctx, l) })
		}
	}
	wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, ok := range asked {
		x := s.uses[name]
		uses = append(uses, x.list...)
		switch {
		case *ok:
		case x.at.IsZero():
			missing[name] = fmt.Sprintf("%s did not say which addresses it uses, so only the plan counts for it", name)
		default:
			missing[name] = fmt.Sprintf("%s does not answer. What it uses was last known %s ago", name, time.Since(x.at).Round(time.Second))
		}
	}
	return uses, missing
}
