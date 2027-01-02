package controllers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	readEvery  = 30 * time.Second
	firstRetry = 30 * time.Second
	lastRetry  = 15 * time.Minute
	workTime   = 3 * time.Minute
)

// readTime is how often a controller is read. Services in the cloud limit it.
func readTime(t api.ControllerType) time.Duration {
	switch t {
	case api.ControllerTypeMeraki, api.ControllerTypeNebula, api.ControllerTypeAruba, api.ControllerTypeRuckus:
		return 4 * readEvery
	}
	return readEvery
}

// Manager follows the controllers in the configuration.
type Manager struct {
	// Running is the configuration in force, and whether it is there to stay.
	Running func() (c model.Config, confirmed bool)
	// Want tells what the firewall needs from a controller.
	Want func(c model.Config, x api.Controller) Want
	// Quarantined lists the hardware addresses of devices to keep off the
	// network. Nil if nothing does that.
	Quarantined func() []string
	// Active tells whether this firewall is the one that writes. In a cluster
	// only one does.
	Active func() bool

	path     string
	again    chan struct{}
	isolated string // what was in quarantine in the last round

	mu      sync.Mutex
	entries map[string]*entry
	blocked map[string][]string // by controller, what we blocked there

	ordersPath string
	tryAgain   time.Duration
	ctx        context.Context // of Run, nil before
	orders     orders
	busy       map[string]bool // controllers that an order is being carried out on
	count      int
}

type entry struct {
	settings string
	link     Link
	facts    Facts
	seen     time.Time
	failure  string
	wait     time.Duration
	retry    time.Time
	work     sync.Mutex // one thing at a time on a controller
}

// New creates a manager that remembers in path what it blocked.
func New(path string) *Manager {
	m := &Manager{path: path, again: make(chan struct{}, 1), entries: map[string]*entry{}, blocked: map[string][]string{}, Active: func() bool { return true }}
	m.ordersPath, m.tryAgain, m.busy = strings.TrimSuffix(path, ".json")+"-actions.json", tryEvery, map[string]bool{}
	_ = store.ReadJSON(path, &m.blocked) // missing on the first start
	_ = store.ReadJSON(m.ordersPath, &m.orders)
	if m.orders.Waiting == nil {
		m.orders.Waiting = map[string][]order{}
	}
	if m.orders.Turned == nil {
		m.orders.Turned = map[string][]turned{}
	}
	for _, l := range m.orders.Waiting {
		for i := range l {
			m.count++
			l[i].number = m.count
		}
	}
	return m
}

func hash(c api.Controller) string {
	c.Skip, c.Description = nil, nil
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Again looks at the controllers now.
func (m *Manager) Again() {
	select {
	case m.again <- struct{}{}:
	default:
	}
}

// Run follows the controllers until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	m.mu.Lock()
	m.ctx = ctx
	for n := range m.orders.Waiting {
		m.work(n)
	}
	m.mu.Unlock()
	for {
		m.round(ctx)
		select {
		case <-ctx.Done():
			m.mu.Lock()
			defer m.mu.Unlock()
			for _, e := range m.entries {
				if e.link != nil {
					e.link.Close()
				}
			}
			return
		case <-t.C:
		case <-m.again:
			m.mu.Lock()
			for _, e := range m.entries {
				e.retry = time.Time{}
			}
			m.mu.Unlock()
		}
	}
}

// hurry looks at the controllers now if the quarantine changed.
func (m *Manager) hurry() {
	if m.Quarantined == nil {
		return
	}
	now := strings.Join(slices.Sorted(slices.Values(m.Quarantined())), " ")
	if now != m.isolated {
		m.isolated = now
		m.mu.Lock()
		for _, e := range m.entries {
			e.retry = time.Time{}
		}
		m.mu.Unlock()
	}
}

func (m *Manager) round(ctx context.Context) {
	m.hurry()
	c, confirmed := m.Running()
	known := map[string]bool{}
	var wg sync.WaitGroup
	m.mu.Lock()
	for _, x := range model.List(c.Controllers) {
		if model.Bool(x.Disabled) {
			continue
		}
		known[x.Name] = true
		e := m.entries[x.Name]
		if e == nil || e.settings != hash(x) {
			if e != nil && e.link != nil {
				go e.link.Close()
			}
			e = &entry{settings: hash(x)}
			m.entries[x.Name] = e
		}
		if time.Now().Before(e.retry) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.follow(ctx, c, x, e, confirmed)
		}()
	}
	for n, e := range m.entries {
		if !known[n] {
			delete(m.entries, n)
			if e.link != nil {
				go e.link.Close()
			}
		}
	}
	m.mu.Unlock()
	wg.Wait()
}

func (m *Manager) follow(ctx context.Context, c model.Config, x api.Controller, e *entry, confirmed bool) {
	ctx, done := context.WithTimeout(ctx, workTime)
	defer done()
	e.work.Lock()
	defer e.work.Unlock()
	w := m.Want(c, x)
	facts, err := e.read(ctx, x)
	if err == nil {
		facts.mark(w)
		if confirmed && m.Active() {
			err = m.write(ctx, c, x, e, &facts, w)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		if e.failure != "" {
			slog.Info("a controller works again", "name", x.Name)
		}
		e.facts, e.seen, e.failure, e.wait, e.retry = facts, time.Now(), "", 0, time.Now().Add(readTime(x.Type))
		m.compare(x.Name, facts)
		return
	}
	if ctx.Err() == context.Canceled {
		return
	}
	if e.failure != err.Error() {
		slog.Warn("a controller does not work", "name", x.Name, "error", err)
	}
	if facts.Product != "" {
		e.facts, e.seen = facts, time.Now() // reading worked
	}
	e.failure = err.Error()
	e.wait = min(max(e.wait*2, firstRetry), lastRetry)
	e.retry = time.Now().Add(e.wait)
}

// read signs in where needed. A session can end at any time, so it tries twice.
func (e *entry) read(ctx context.Context, x api.Controller) (f Facts, err error) {
	for range 2 {
		fresh := e.link == nil
		if fresh {
			if e.link, err = Open(ctx, x); err != nil {
				e.link = nil
				return Facts{}, err
			}
		}
		if f, err = e.link.Facts(ctx); err == nil {
			return f, nil
		}
		e.link.Close()
		e.link = nil
		if fresh {
			break
		}
	}
	return Facts{}, err
}

// write creates the VLANs that belong there, and follows the quarantine.
func (m *Manager) write(ctx context.Context, c model.Config, x api.Controller, e *entry, f *Facts, w Want) error {
	made := false
	for _, i := range c.Interfaces {
		n := model.Int(i.VlanId)
		if n == 0 || !slices.Contains(model.List(i.Controllers), x.Name) || f.network(n) != nil {
			continue
		}
		net := Wanted{Name: i.Name, VLAN: n}
		if at := slices.IndexFunc(w.Networks, func(y Wanted) bool { return y.VLAN == n }); at >= 0 {
			net = w.Networks[at]
		}
		if err := e.link.AddNetwork(ctx, *f, w, net); err != nil {
			return fmt.Errorf("VLAN %d was not created: %w", n, err)
		}
		made = true
		events.Publish("controller", x.Name, fmt.Sprintf("VLAN %d (%s) was created on %s", n, net.Name, x.Name))
	}
	if made {
		next, err := e.link.Facts(ctx)
		if err != nil {
			return err
		}
		next.mark(w)
		*f = next
	}
	if m.Quarantined == nil {
		return nil
	}
	want := m.Quarantined()
	m.mu.Lock()
	now := slices.Clone(m.blocked[x.Name])
	m.mu.Unlock()
	for _, a := range append(slices.Clone(want), now...) {
		on, was := slices.Contains(want, a), slices.Contains(now, a)
		// Without its switch or access point, many others would be cut off.
		own := slices.ContainsFunc(f.Equipment, func(e Equipment) bool { return e.MAC == a })
		if on == was || slices.Contains(w.MACs, a) || on && own {
			continue
		}
		if err := e.link.Block(ctx, a, on); errors.Is(err, ErrUnsupported) {
			return nil // the firewall itself still keeps it in quarantine
		} else if err != nil {
			return fmt.Errorf("the quarantine of %s was not passed on: %w", a, err)
		}
		if on {
			now = append(now, a)
		} else {
			now = slices.DeleteFunc(now, func(s string) bool { return s == a })
		}
		m.mu.Lock()
		m.blocked[x.Name] = slices.Clone(now)
		err := store.WriteJSON(m.path, m.blocked)
		m.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// mark finds the ports that lead to other equipment or the firewall, and names
// the VLANs of the firewall for equipment that has no names for them.
func (f *Facts) mark(w Want) {
	for _, n := range w.Networks {
		if have := f.network(n.VLAN); have != nil && have.Name == fmt.Sprintf("VLAN %d", n.VLAN) {
			have.Name = n.Name
		} else if have == nil && slices.ContainsFunc(f.Carried, func(l string) bool { return vlanIn(l, n.VLAN) }) {
			f.Networks = append(f.Networks, Network{ID: fmt.Sprint(n.VLAN), Name: n.Name, VLAN: n.VLAN})
		}
	}
	leads := map[[2]string]bool{}
	for _, c := range f.Clients {
		if slices.Contains(w.MACs, c.MAC) {
			leads[[2]string{c.Equipment, c.Port}] = true
		}
	}
	for _, e := range f.Equipment {
		leads[[2]string{e.Above, e.AbovePort}] = true
	}
	for i := range f.Equipment {
		for j := range f.Equipment[i].Ports {
			if p := &f.Equipment[i].Ports[j]; leads[[2]string{f.Equipment[i].MAC, p.ID}] {
				p.Uplink, p.Leads = true, true
			}
		}
	}
	f.gather()
}

// Place tells where a device is connected.
type Place struct{ Controller, Equipment, EquipmentMAC, Port, Wifi, Name, Address string }

// Places finds where devices are, by hardware address. Several switches see the
// same device, and the one with the fewest others at that port is the nearest.
func (m *Manager) Places() map[string]Place {
	m.mu.Lock()
	defer m.mu.Unlock()
	out, others := map[string]Place{}, map[string]int{}
	names := make([]string, 0, len(m.entries))
	for n := range m.entries {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		f := m.entries[name].facts
		at := map[[2]string]int{}
		for _, c := range f.Clients {
			at[[2]string{c.Equipment, c.Port}]++
		}
		for _, c := range f.Clients {
			i := slices.IndexFunc(f.Equipment, func(e Equipment) bool { return e.MAC == c.Equipment })
			if i < 0 {
				continue
			}
			n := at[[2]string{c.Equipment, c.Port}]
			if c.Wifi != "" {
				n = 0
			}
			if was, ok := others[c.MAC]; ok && was <= n {
				continue
			}
			others[c.MAC] = n
			out[c.MAC] = Place{name, f.Equipment[i].Name, c.Equipment, c.Port, c.Wifi, c.Name, c.Address}
		}
	}
	return out
}

// Status tells about every controller of c.
func (m *Manager) Status(c model.Config) []api.ControllerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.ControllerStatus{}
	str := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	for _, x := range model.List(c.Controllers) {
		s := api.ControllerStatus{Name: x.Name, Type: string(x.Type), State: api.ControllerStatusStateOff, ReadOnly: model.ReadOnly(x.Type), Equipment: []api.ControllerEquipment{}, Networks: []api.ControllerNetwork{}, Wifi: []api.ControllerWifi{}, Interfaces: []api.ControllerInterface{}}
		if !model.Bool(x.Disabled) && (m.Active == nil || m.Active()) {
			s.State = api.ControllerStatusStateStarting
		}
		if e := m.entries[x.Name]; e != nil && !model.Bool(x.Disabled) {
			s.State = api.ControllerStatusStateStarting
			if !e.seen.IsZero() {
				s.State, s.Seen = api.ControllerStatusStateConnected, &e.seen
			}
			if e.failure != "" {
				s.State, s.Error = api.ControllerStatusStateFault, &e.failure
			}
			f := e.facts
			s.Product, s.Version, s.Devices = str(f.Product), str(f.Version), len(f.Clients)
			for _, q := range f.Equipment {
				y := api.ControllerEquipment{Mac: q.MAC, Name: q.Name, Model: str(q.Model), Kind: q.Kind, Address: str(q.Address), Version: str(q.Version), Up: q.Up, Above: str(q.Above), AbovePort: str(q.AbovePort), Ports: []api.ControllerPort{}, CanReboot: q.CanRestart}
				for _, p := range q.Ports {
					z := api.ControllerPort{Id: p.ID, Name: str(p.Name), Up: p.Up}
					if !p.NoVLAN {
						z.Vlan = &p.VLAN
					}
					if p.Uplink {
						z.Uplink = &p.Uplink
					}
					y.Ports = append(y.Ports, z)
				}
				s.Equipment = append(s.Equipment, y)
			}
			for _, n := range f.Networks {
				s.Networks = append(s.Networks, api.ControllerNetwork{Name: n.Name, Vlan: n.VLAN})
			}
			for _, w := range f.Wifi {
				y := api.ControllerWifi{Id: w.ID, Name: w.Name, Vlan: w.VLAN, Enabled: w.Enabled}
				if w.Fixed {
					y.Fixed = &w.Fixed
				}
				s.Wifi = append(s.Wifi, y)
			}
			s.Interfaces = m.interfaces(x.Name, f)
		}
		out = append(out, s)
	}
	return out
}

// With opens a controller for one job, and reads it first.
func (m *Manager) With(ctx context.Context, x api.Controller, w Want, job func(context.Context, Link, Facts) error) error {
	ctx, done := context.WithTimeout(ctx, workTime)
	defer done()
	l, err := Open(ctx, x)
	if err != nil {
		return err
	}
	defer l.Close()
	f, err := l.Facts(ctx)
	if err != nil {
		return err
	}
	f.mark(w)
	return job(ctx, l, f)
}

// SetPort chooses the network of the devices at a port.
func (m *Manager) SetPort(ctx context.Context, x api.Controller, w Want, equipment, port string, vlan int) error {
	defer m.Again()
	return m.With(ctx, x, w, func(ctx context.Context, l Link, f Facts) error {
		if _, _, err := f.port(equipment, port); err != nil {
			return err
		}
		return l.SetPort(ctx, f, equipment, port, vlan)
	})
}

// SetWifi chooses the network of the devices on a wireless network.
func (m *Manager) SetWifi(ctx context.Context, x api.Controller, w Want, id string, vlan int) error {
	defer m.Again()
	return m.With(ctx, x, w, func(ctx context.Context, l Link, f Facts) error {
		if !slices.ContainsFunc(f.Wifi, func(y Wifi) bool { return y.ID == id }) {
			return fmt.Errorf("there is no Wi-Fi network %q", id)
		}
		return l.SetWifi(ctx, f, id, vlan)
	})
}

// Result is how a change went.
type Result struct {
	ID, Title string
	Err       error
}

// Change makes the changes with these IDs, one after the other. It reads the
// settings again before, and tells of a change that did not hold.
func (m *Manager) Change(ctx context.Context, x api.Controller, w Want, ids []string) ([]Result, error) {
	defer m.Again()
	var out []Result
	err := m.With(ctx, x, w, func(ctx context.Context, l Link, f Facts) error {
		found, err := l.Check(ctx, f, w)
		if err != nil {
			return err
		}
		for _, y := range found {
			if slices.Contains(ids, y.ID) && y.Fix != nil {
				out = append(out, Result{y.ID, y.Title, y.Fix(ctx)})
			}
		}
		if f, err = l.Facts(ctx); err != nil {
			return err
		}
		left, err := l.Check(ctx, f, w)
		if err != nil {
			return err
		}
		for i := range out {
			if out[i].Err == nil && slices.ContainsFunc(left, func(y Finding) bool { return y.ID == out[i].ID }) {
				out[i].Err = fmt.Errorf("the controller accepted the change, but still has the old setting")
			}
		}
		return nil
	})
	if len(out) > 0 && err != nil {
		slog.Warn("the changes on a controller could not be checked", "name", x.Name, "error", err)
		return out, nil
	}
	return out, err
}
