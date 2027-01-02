// Package quarantine tells people about attacks, and cuts devices inside off
// for a while when they attack others.
package quarantine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	tick = 5 * time.Second
	// Rules are loaded a moment after they were written, so the list is sent
	// again for so long.
	settle = 30 * time.Second

	// One alert for each sender and reason in this time, and no more than so
	// many for all of them together.
	alertEvery = time.Hour
	maxAlerts  = 20
)

// Reasons that this package gives itself.
const (
	Attack = "attack"
	Threat = "threat"
	Decoy  = "decoy"
	Dns    = "dns"
	Scan   = "scan"
	Flood  = "flood"
	SignIn = "sign-in"
	Manual = "manual"
)

var (
	// ErrNotFound is returned for a device that is not in quarantine.
	ErrNotFound = errors.New("this device is not in quarantine")
	// ErrNotBlocked is returned for a sender that is not blocked.
	ErrNotBlocked = errors.New("this sender is not blocked")
)

// Refusal says why something cannot go into quarantine.
type Refusal string

func (r Refusal) Error() string { return string(r) }

func refuse(format string, a ...any) error { return Refusal(fmt.Sprintf(format, a...)) }

// Finding is something bad that a device did.
type Finding struct {
	Addr   netip.Addr
	Reason string // one word, such as attack or dns
	Text   string // a sentence for people
	Act    bool   // the device may go into quarantine for it

	// stopped means that nothing got through, so one from outside is no news.
	stopped bool
	block   bool // the sender may be blocked for it, if it is on the internet
	quiet   bool // no alert, because there is one already
	// kind of event for the alert. Empty means attack.
	kind string
}

// Place is where an address is.
type Place struct {
	Interface string
	MAC       string // empty behind another router
	Outside   bool   // only the default route leads there
	Own       bool   // it belongs to the firewall
	Gateway   bool   // others are behind it
}

// Neighbour is a device on a connected network.
type Neighbour struct {
	Addr      netip.Addr
	Interface string
	MAC       string
}

// alerts counts those of one kind in an hour, so that a minor kind cannot hold
// back another.
type alerts struct {
	count int
	hour  time.Time
}

// Manager keeps the list of devices in quarantine.
type Manager struct {
	// What it needs from the rest of the firewall.
	Nft func(ctx context.Context, script string) error
	// Near reports whether the firewall or a router that it uses is in a network.
	Near       func(ctx context.Context, p netip.Prefix) bool
	Cut        func(ctx context.Context, match func(netip.Addr) bool) error
	Neighbours func(ctx context.Context) ([]Neighbour, error)
	Find       func(ctx context.Context, a netip.Addr) (Place, error)
	Contents   func(model.Config) objects.Contents
	Leads      func() bool // of a cluster, the member that speaks for both
	// Note writes to the log what is no reason for an alert.
	Note func(kind, name, text string)

	file     string
	wake     chan struct{}
	findings chan Finding

	mu    sync.Mutex
	c     model.Config
	state State
	seen  map[string][]netip.Addr // addresses of devices, by ID
	again time.Time               // send the list again until then

	// Only Run uses these.
	told   map[string]time.Time
	alerts map[string]*alerts // by kind of event

	// apply is held while the list goes to the kernel, so that an older one
	// cannot come last.
	apply sync.Mutex
	held  map[string]Device       // what the kernel has
	ended map[string][]netip.Addr // addresses of devices whose connections were ended
	sent  string
}

// New loads the devices from dir.
func New(dir string) *Manager {
	m := &Manager{
		Leads: func() bool { return true }, Note: func(string, string, string) {},
		file: filepath.Join(dir, "quarantine.json"), wake: make(chan struct{}, 1), findings: make(chan Finding, 256),
		state: State{}, seen: map[string][]netip.Addr{}, told: map[string]time.Time{}, alerts: map[string]*alerts{}, held: map[string]Device{}, ended: map[string][]netip.Addr{},
	}
	s := State{}
	if err := store.ReadJSON(m.file, &s); err == nil && s != nil {
		m.state = s
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the devices in quarantine are forgotten", "error", err)
	}
	return m
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.c = c
	m.mu.Unlock()
	m.poke()
}

// Place is part of engine.Placer.
func (m *Manager) Place(c model.Config) model.Config { return c }

// Placed is part of engine.Placer. New rules begin with the devices that were
// in quarantine before.
func (m *Manager) Placed(c model.Config, r *render.Rendered) {
	if !uses(c) {
		return
	}
	excepted := m.excepted(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.again = time.Now().Add(settle)
	*r.Quarantine = m.list(m.active(c, excepted, time.Now()))
}

// uses reports whether c has anything for this package to do.
func uses(c model.Config) bool {
	_, a := model.Quarantine(c)
	_, b := model.BlockAttackers(c)
	return a || b
}

// excepted returns a function that finds devices that never go into quarantine,
// and senders that are never blocked.
func (m *Manager) excepted(c model.Config) func(d Device, as []netip.Addr) bool {
	q, _ := model.Quarantine(c)
	b, _ := model.BlockAttackers(c)
	inside, outside := model.List(q.Exceptions), model.List(b.Exceptions)
	if len(inside)+len(outside) == 0 {
		return func(Device, []netip.Addr) bool { return false }
	}
	contents := m.Contents(c)
	all := func(names []string) (ranges []ipset.Range, macs []string) {
		for _, n := range names {
			ranges = append(ranges, contents[n]...)
			macs = append(macs, objects.MACs(c, n)...)
		}
		return ipset.Merge(ranges), macs
	}
	devices, macs := all(inside)
	senders, _ := all(outside)
	return func(d Device, as []netip.Addr) bool {
		if d.Blocked.IsValid() {
			return slices.ContainsFunc(append(slices.Clone(as), d.Addr), func(a netip.Addr) bool { return ipset.Contains(senders, a) })
		}
		return d.MAC != "" && slices.ContainsFunc(macs, func(x string) bool { return strings.EqualFold(x, d.MAC) }) ||
			slices.ContainsFunc(as, func(a netip.Addr) bool { return ipset.Contains(devices, a) })
	}
}

// addresses of a device. It needs m.mu.
func (m *Manager) addresses(d Device) []netip.Addr {
	if as, ok := m.seen[d.ID]; ok {
		return as
	}
	if !d.Addr.IsValid() || d.Blocked.IsValid() {
		return nil
	}
	return []netip.Addr{d.Addr}
}

// active returns the devices that c keeps in quarantine now. It needs m.mu.
func (m *Manager) active(c model.Config, excepted func(Device, []netip.Addr) bool, now time.Time) map[string]Device {
	out := map[string]Device{}
	_, devices := model.Quarantine(c)
	_, senders := model.BlockAttackers(c)
	for id, d := range m.state {
		on := devices
		if d.Blocked.IsValid() {
			on = senders
		}
		if on && now.Before(d.Until) && !d.Released && !excepted(d, m.addresses(d)) {
			out[id] = d
		}
	}
	return out
}

// list needs m.mu.
func (m *Manager) list(in map[string]Device) []render.Isolated {
	out := []render.Isolated{}
	for _, id := range slices.Sorted(maps.Keys(in)) {
		out = append(out, render.Isolated{MAC: in[id].MAC, Addrs: slices.Clone(m.addresses(in[id])), Until: in[id].Until, Blocked: in[id].Blocked})
	}
	return out
}

// refresh brings the kernel up to date, and ends the connections of devices
// that are new.
func (m *Manager) refresh(ctx context.Context) error {
	m.apply.Lock()
	defer m.apply.Unlock()
	m.mu.Lock()
	c := m.c
	busy := len(m.state) > 0 || len(m.held) > 0
	m.mu.Unlock()
	if !busy {
		return nil
	}
	on := uses(c)
	if on {
		m.look(ctx, c)
	}
	excepted := m.excepted(c)
	m.mu.Lock()
	now := m.active(c, excepted, time.Now())
	list := m.list(now)
	again := time.Now().Before(m.again)
	// Addresses too, because a device can have got another one.
	sent := fmt.Sprint(list)
	var cut []netip.Addr
	var senders []netip.Prefix
	ended := map[string][]netip.Addr{}
	for id, d := range now {
		if _, was := m.held[id]; !was && d.Blocked.IsValid() {
			senders = append(senders, d.Blocked)
		} else if !d.Blocked.IsValid() {
			// Also an address that the device got, or showed, later.
			as := slices.Clone(m.addresses(d))
			for _, a := range as {
				if !slices.Contains(m.ended[id], a) {
					cut = append(cut, a)
				}
			}
			ended[id] = as
		}
	}
	m.mu.Unlock()
	if on && (again || sent != m.sent) {
		if err := m.Nft(ctx, render.QuarantineUpdate(c, list)); err != nil {
			return err
		}
		m.sent = sent
	}
	for id, d := range m.held {
		if _, still := now[id]; still || !m.Leads() {
			continue
		}
		if d.Blocked.IsValid() {
			m.Note("sender-over", senderID(d.Blocked), senderID(d.Blocked)+" is no longer blocked")
		} else {
			events.Publish("quarantine-over", id, m.name(d)+" is no longer in quarantine")
		}
	}
	m.held, m.ended = now, ended
	m.mu.Lock()
	maps.DeleteFunc(m.seen, func(id string, _ []netip.Addr) bool { _, ok := m.state[id]; return !ok })
	m.mu.Unlock()
	if len(cut)+len(senders) > 0 {
		// The fast path does not look at the list.
		if err := m.Cut(ctx, func(a netip.Addr) bool {
			return slices.Contains(cut, a) || slices.ContainsFunc(senders, func(p netip.Prefix) bool { return p.Contains(a) })
		}); err != nil {
			slog.Error("connections of a device in quarantine may go on", "error", err)
		}
	}
	return nil
}

func (m *Manager) name(d Device) string {
	if d.MAC == "" || !d.Addr.IsValid() {
		return "The device " + d.ID
	}
	return "The device " + d.Addr.String() + " (" + d.MAC + ")"
}

// look finds the addresses that the devices have now. One that is silent keeps
// those it had, until another device has them.
func (m *Manager) look(ctx context.Context, c model.Config) {
	ns, err := m.Neighbours(ctx)
	if err != nil {
		slog.Warn("cannot look for devices in quarantine", "error", err)
		return
	}
	ports := model.QuarantineInterfaces(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	owner := map[netip.Addr]string{}
	for _, n := range ns {
		if slices.Contains(ports, n.Interface) && !n.Addr.IsLinkLocalUnicast() {
			owner[n.Addr] = n.MAC
		}
	}
	now := time.Now()
	for id, d := range m.state {
		if d.MAC == "" || d.Released || !now.Before(d.Until) {
			continue
		}
		as := slices.DeleteFunc(slices.Clone(m.addresses(d)), func(a netip.Addr) bool { o, ok := owner[a]; return ok && o != d.MAC })
		for a, mac := range owner {
			if mac == d.MAC && !slices.Contains(as, a) {
				as = append(as, a)
			}
		}
		slices.SortFunc(as, netip.Addr.Compare)
		m.seen[id] = as
	}
}

// Run judges findings, and ends what is over.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		if err := m.refresh(ctx); err != nil {
			slog.Error("the devices in quarantine cannot be sent to the kernel", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-t.C:
		case f := <-m.findings:
			m.judge(ctx, f)
		}
	}
}

// ---- findings ----

// Report takes a finding from another part of the firewall. It never waits. In
// a storm some get lost, and the next one counts.
func (m *Manager) Report(f Finding) {
	select {
	case m.findings <- f:
	default:
	}
}

var ranks = map[api.IpsSeverity]int{api.IpsSeverityCritical: 3, api.IpsSeverityMajor: 2, api.IpsSeverityMinor: 1}

// Event takes an entry of the traffic log. It never waits.
func (m *Manager) Event(e api.Event) {
	if e.Limit != nil && e.Source != nil {
		m.over(e)
		return
	}
	if e.Source == nil || e.Kind != api.EventKindIps && e.Kind != api.EventKindThreat {
		return
	}
	a, err := netip.ParseAddr(*e.Source)
	if err != nil {
		return
	}
	m.mu.Lock()
	q, on := model.Quarantine(m.c)
	b, blocks := model.BlockAttackers(m.c)
	m.mu.Unlock()
	reasons := model.List(q.Reasons)
	if e.Kind == api.EventKindThreat {
		if e.Action != nil && *e.Action == api.EventActionAlert {
			return // the list only writes to the log
		}
		// Threat blocking has an alert of its own.
		if on && slices.Contains(reasons, api.QuarantineReasonsThreat) {
			m.Report(Finding{Addr: a, Reason: Threat, Act: true, quiet: true,
				Text: fmt.Sprintf("Tried to reach %s, which is on the list %s", model.Str(e.Destination), model.Str(e.List))})
		}
		return
	}
	if e.Severity == nil {
		return
	}
	least := ranks[api.IpsSeverityMajor]
	if q.Severity != nil && *q.Severity != "" {
		least = ranks[api.IpsSeverity(*q.Severity)]
	}
	rank := ranks[*e.Severity]
	f := Finding{
		Addr: a, Reason: Attack, stopped: e.Action != nil && *e.Action == api.EventActionBlock, quiet: rank < ranks[api.IpsSeverityMajor],
		block: blocks && rank >= ranks[api.IpsSeverityMajor] && model.Blocks(b, api.BlockAttackersReasonsAttack),
		Act:   on && rank >= least && (len(reasons) == 0 || slices.Contains(reasons, api.QuarantineReasonsAttack)),
	}
	if f.quiet && !f.Act {
		return
	}
	how := "It was only reported, not stopped"
	if f.stopped {
		how = "It was stopped"
	}
	f.Text = fmt.Sprintf("Attack on %s: %s. %s", model.Str(e.Destination), cmp.Or(model.Str(e.Signature), "unknown"), how)
	m.Report(f)
}

// over takes a sender that went over a limit of a policy. People hear about a
// scan, and about what gets a device blocked, but not about a busy one that
// only has to slow down.
func (m *Manager) over(e api.Event) {
	a, err := netip.ParseAddr(*e.Source)
	if err != nil {
		return
	}
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	gs := model.Guards(c)
	i := slices.IndexFunc(gs, func(g model.Guarded) bool { return g.Name == model.Str(e.Policy) })
	if i < 0 || fromInternet(c, model.Str(e.In)) {
		return
	}
	q, on := model.Quarantine(c)
	text, reason := Over(gs[i], *e.Limit), Flood
	if *e.Limit == api.EventLimitScan {
		reason = Scan
	}
	f := Finding{Addr: a, Reason: reason, Text: text, kind: "behaviour", stopped: true, quiet: reason == Flood && !gs[i].Blocks(),
		Act: on && slices.Contains(model.List(q.Reasons), api.QuarantineReasons(reason))}
	if f.Act || !f.quiet {
		m.Report(f)
	}
}

// fromInternet reports whether what comes in at a port comes from the internet.
// Neighbours on that line are no devices of ours either.
func fromInternet(c model.Config, port string) bool {
	zones := model.UplinkZones(c)
	return slices.ContainsFunc(c.Zones, func(z api.Zone) bool {
		return slices.Contains(zones, z.Name) && slices.Contains(z.Interfaces, port)
	})
}

// Over says in words which limit of a policy somebody went over.
func Over(g model.Guarded, limit api.EventLimit) string {
	n, what := g.Guard.NewPerMinute, "new connections in a minute"
	switch limit {
	case api.EventLimitOpen:
		n, what = g.Guard.Open, "open connections"
	case api.EventLimitScan:
		n, what = g.Guard.Scans, "different addresses and ports in a minute"
	}
	text := "Over a limit of the policy " + g.Name
	if n != nil {
		text = fmt.Sprintf("Tried more than %d %s, the limit of the policy %s", *n, what, g.Name)
	}
	if g.Blocks() {
		return text + ". It is blocked for a while"
	}
	return text
}

// Caught takes a connection to a decoy.
func (m *Manager) Caught(from netip.Addr, text string) {
	m.mu.Lock()
	q, _ := model.Quarantine(m.c)
	m.mu.Unlock()
	m.Report(Finding{Addr: from, Reason: Decoy, Text: text, Act: slices.Contains(model.List(q.Reasons), api.QuarantineReasonsDecoy)})
}

// Asked takes a device that asks for names in a suspicious way.
func (m *Manager) Asked(from netip.Addr, text string) {
	m.mu.Lock()
	q, _ := model.Quarantine(m.c)
	m.mu.Unlock()
	m.Report(Finding{Addr: from, Reason: Dns, Text: text, Act: slices.Contains(model.List(q.Reasons), api.QuarantineReasonsDns)})
}

// Unusual takes unusual behaviour of a device. check is the reason that
// quarantine may have for it. quiet means that people know already.
func (m *Manager) Unusual(from netip.Addr, check, text string, quiet bool) {
	m.mu.Lock()
	q, on := model.Quarantine(m.c)
	m.mu.Unlock()
	f := Finding{Addr: from, Reason: check, Text: text, kind: "behaviour", quiet: quiet, Act: on && slices.Contains(model.List(q.Reasons), api.QuarantineReasons(check))}
	if f.Act || !quiet {
		m.Report(f)
	}
}

func (m *Manager) judge(ctx context.Context, f Finding) {
	p, err := m.Find(ctx, f.Addr)
	if err != nil {
		p.Outside = true // no way back, so nobody inside
	}
	if !f.quiet && !p.Own && !(p.Outside && f.stopped) {
		m.tell(f)
	}
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	if f.block {
		b, _ := model.BlockAttackers(c)
		if _, err := m.putSender(ctx, c, f, p, model.BlockTime(b), ""); err != nil {
			slog.Debug("a sender is not blocked", "address", f.Addr, "reason", err)
		}
	}
	if !f.Act || p.Outside {
		return
	}
	q, on := model.Quarantine(c)
	if !on {
		return
	}
	if _, err := m.put(c, f, p, model.QuarantineTime(q), ""); err != nil {
		slog.Info("a device is not put in quarantine", "address", f.Addr, "reason", err)
	}
}

// tell sends an alert, but not one for each packet.
func (m *Manager) tell(f Finding) {
	now := time.Now()
	maps.DeleteFunc(m.told, func(_ string, t time.Time) bool { return now.Sub(t) >= alertEvery })
	kind := cmp.Or(f.kind, "attack")
	n := m.alerts[kind]
	if n == nil {
		n = &alerts{}
		m.alerts[kind] = n
	}
	if now.Sub(n.hour) >= alertEvery {
		n.hour, n.count = now, 0
	}
	key := kind + " " + f.Reason + " " + f.Addr.String()
	if _, ok := m.told[key]; ok || n.count > maxAlerts {
		return
	}
	m.told[key] = now
	if n.count++; n.count > maxAlerts {
		text := "Many more attacks are going on. The log has them all. The next alert about attacks comes in an hour at most"
		if kind == "behaviour" {
			text = "Many more devices behave in an unusual way. The page Unusual behaviour and the log have them all. The next alert about it comes in an hour at most"
		}
		events.Publish(kind, "many", text)
		return
	}
	events.Publish(kind, f.Addr.String(), f.Addr.String()+": "+f.Text)
}

// put brings a device into quarantine, or makes its time there longer.
func (m *Manager) put(c model.Config, f Finding, p Place, long time.Duration, by string) (Device, error) {
	d, news, err := m.enter(c, f, p, long, by)
	if news != "" {
		events.Publish("quarantine", d.ID, news)
	}
	return d, err
}

// enter does the work of put, and returns what to tell people.
func (m *Manager) enter(c model.Config, f Finding, p Place, long time.Duration, by string) (Device, string, error) {
	switch {
	case p.Own:
		return Device{}, "", refuse("%s belongs to the firewall itself", f.Addr)
	case p.Gateway:
		return Device{}, "", refuse("%s is a router that the firewall uses, so everything behind it would be cut off", f.Addr)
	case !slices.Contains(model.QuarantineInterfaces(c), p.Interface):
		return Device{}, "", refuse("%s is not in a zone that you chose for quarantine", f.Addr)
	case m.excepted(c)(Device{MAC: p.MAC}, []netip.Addr{f.Addr}):
		return Device{}, "", refuse("%s is an exception", f.Addr)
	}
	d, in, err := m.keep(Device{ID: cmp.Or(p.MAC, f.Addr.String()), MAC: p.MAC, Addr: f.Addr, Interface: p.Interface, Reason: f.Reason, Text: f.Text, By: by}, long)
	if err != nil || in {
		return d, "", err
	}
	who := ""
	if by != "" {
		who = by + ": "
	}
	return d, fmt.Sprintf("%s is in quarantine until %s. %s%s", m.name(d), d.Until.In(model.Location(c)).Format("2006-01-02 15:04"), who, d.Text), nil
}

// keep writes d down for a time that starts now. in reports that it was there
// already.
func (m *Manager) keep(d Device, long time.Duration) (_ Device, in bool, _ error) {
	now := time.Now().UTC()
	d.Since, d.Until, d.Changed = now, now.Add(long), now
	manual := d.Reason == Manual
	m.mu.Lock()
	defer m.mu.Unlock()
	old, known := m.state[d.ID]
	in = known && !old.Released && now.Before(old.Until)
	switch {
	case !manual && known && old.Released && now.Sub(old.Changed) < calm:
		return Device{}, false, refuse("somebody released %s less than an hour ago", d.Addr)
	case !manual && in && d.Until.Sub(old.Until) < time.Minute:
		return old, true, nil
	case in && !manual:
		// The first reason stays, and so does the person who did it.
		old.Until, old.Changed = d.Until, now
		d = old
	case in:
		d.Since = old.Since
	}
	if !known && len(m.state) >= maxDevices {
		m.state.purge(now.Add(keepOver))
		if len(m.state) >= maxDevices {
			return Device{}, false, refuse("there are too many already")
		}
	}
	m.state[d.ID] = d
	if !in && !d.Blocked.IsValid() {
		m.seen[d.ID] = []netip.Addr{d.Addr}
	}
	m.save()
	return d, in, nil
}

// ---- by hand ----

// Add puts a device in quarantine for a person. Without minutes the time in the
// settings counts.
func (m *Manager) Add(ctx context.Context, address string, minutes *int, text, by string) (api.QuarantinedDevice, error) {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	q, on := model.Quarantine(c)
	if !on {
		return api.QuarantinedDevice{}, refuse("quarantine is off")
	}
	a, err := m.resolve(ctx, address)
	if err != nil {
		return api.QuarantinedDevice{}, err
	}
	p, err := m.Find(ctx, a)
	if err != nil {
		return api.QuarantinedDevice{}, refuse("%s", err)
	}
	long := model.QuarantineTime(q)
	if minutes != nil {
		long = time.Duration(*minutes) * time.Minute
	}
	d, err := m.put(c, Finding{Addr: a, Reason: Manual, Text: cmp.Or(text, "Put there by hand")}, p, long, by)
	if err != nil {
		return api.QuarantinedDevice{}, err
	}
	if err := m.refresh(ctx); err != nil {
		return api.QuarantinedDevice{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status(d), nil
}

// resolve finds an address for what a person typed.
func (m *Manager) resolve(ctx context.Context, s string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap(), nil
	}
	mac := hardware(s)
	if mac == "" {
		return netip.Addr{}, refuse("%q is neither an IP address nor a hardware address", s)
	}
	ns, err := m.Neighbours(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, n := range ns {
		if n.MAC == mac && !n.Addr.IsLinkLocalUnicast() {
			return n.Addr, nil
		}
	}
	return netip.Addr{}, refuse("no device with the hardware address %s is connected", mac)
}

// Release lets a device go, by its ID or one of its addresses.
func (m *Manager) Release(ctx context.Context, device string) error {
	id := cmp.Or(hardware(device), device)
	a, _ := netip.ParseAddr(device)
	now := time.Now().UTC()
	found := false
	m.mu.Lock()
	for k, d := range m.state {
		if d.Blocked.IsValid() || d.Released || !now.Before(d.Until) || k != id && !(a.IsValid() && slices.Contains(m.addresses(d), a.Unmap())) {
			continue
		}
		d.Released, d.Until, d.Changed = true, now, now
		m.state[k] = d
		found = true
	}
	if found {
		m.save()
	}
	m.mu.Unlock()
	if !found {
		return ErrNotFound
	}
	return m.refresh(ctx)
}

// hardware brings a hardware address into the usual form, or returns nothing.
func hardware(s string) string {
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 {
		return ""
	}
	return mac.String()
}

// Holds reports whether a device is in quarantine now, and why.
func (m *Manager) Holds(device string) (reason string, ok bool) {
	for _, d := range m.Status().Devices {
		if d.Id == device {
			return d.Reason, true
		}
	}
	return "", false
}

// status needs m.mu.
func (m *Manager) status(d Device) api.QuarantinedDevice {
	out := api.QuarantinedDevice{Id: d.ID, Addresses: []string{}, Reason: d.Reason, Text: d.Text, Since: d.Since, Until: d.Until}
	for _, a := range m.addresses(d) {
		out.Addresses = append(out.Addresses, a.String())
	}
	for _, x := range []struct {
		to   **string
		from string
	}{{&out.Mac, d.MAC}, {&out.Interface, d.Interface}, {&out.By, d.By}} {
		if x.from != "" {
			*x.to = &x.from
		}
	}
	return out
}

// Status lists the devices in quarantine.
func (m *Manager) Status() api.QuarantineStatus {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	_, on := model.Quarantine(c)
	out := api.QuarantineStatus{Enabled: on, Devices: []api.QuarantinedDevice{}}
	if !on {
		return out
	}
	excepted := m.excepted(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.active(c, excepted, time.Now()) {
		if !d.Blocked.IsValid() {
			out.Devices = append(out.Devices, m.status(d))
		}
	}
	slices.SortFunc(out.Devices, func(a, b api.QuarantinedDevice) int {
		return cmp.Or(b.Since.Compare(a.Since), strings.Compare(a.Id, b.Id))
	})
	return out
}

// Which returns the end of a connection that c has in quarantine, or an invalid
// address. mac is that of the sender, if known.
func (m *Manager) Which(c model.Config, mac string, from, to netip.Addr) netip.Addr {
	if _, on := model.Quarantine(c); !on {
		return netip.Addr{}
	}
	excepted := m.excepted(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	other := netip.Addr{}
	for _, d := range m.active(c, excepted, time.Now()) {
		as := m.addresses(d)
		if d.Blocked.IsValid() {
			continue
		}
		if mac != "" && d.MAC == mac || slices.Contains(as, from) {
			return from
		}
		if slices.Contains(as, to) {
			other = to
		}
	}
	return other
}
