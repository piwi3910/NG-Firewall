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

	Malware   = "malware"
	NewDevice = "new-device"
)

var (
	// ErrNotFound is returned for a device that is not in quarantine.
	ErrNotFound = errors.New("this device is not in quarantine")
	// ErrNotWaiting is returned for a device that no rule asks about.
	ErrNotWaiting = errors.New("no rule asks about this device")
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

	severity api.IpsSeverity // of an attack
	category string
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
	// Who tells which user is behind an address. Infrastructure lists what the
	// network depends on. Both can be missing.
	Who            func(a netip.Addr) (user string, groups []string)
	Infrastructure func(model.Config) []Protected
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

	uplinks   map[string]bool // interfaces where the internet comes in
	sightings []Sighting      // what devices inside did, the latest last
	since     time.Time       // when that began
	seenFile  string
	unsaved   bool
	saved     time.Time

	// Only Run uses these.
	told   map[string]time.Time
	alerts map[string]*alerts // by kind of event
	places map[netip.Addr]placed
	near   []Neighbour
	nearAt time.Time
	page   page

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
		seenFile: filepath.Join(dir, "detections.json"), since: time.Now().UTC(), saved: time.Now(), places: map[netip.Addr]placed{},
		state: State{}, seen: map[string][]netip.Addr{}, told: map[string]time.Time{}, alerts: map[string]*alerts{}, held: map[string]Device{}, ended: map[string][]netip.Addr{},
	}
	s := State{}
	if err := store.ReadJSON(m.file, &s); err == nil && s != nil {
		m.state = s
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the devices in quarantine are forgotten", "error", err)
	}
	m.loadSightings()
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
	uplinks := map[string]bool{}
	for _, z := range c.Zones {
		if slices.Contains(model.UplinkZones(c), z.Name) {
			for _, i := range z.Interfaces {
				uplinks[i] = true
			}
		}
	}
	m.mu.Lock()
	m.c, m.uplinks = c, uplinks
	m.mu.Unlock()
	m.poke()
}

func (m *Manager) isUplink(port string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.uplinks[port]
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

// excepted returns a function that finds devices that the configuration keeps
// out of quarantine now, and senders that are never blocked.
func (m *Manager) excepted(c model.Config) func(d Device, as []netip.Addr) bool {
	b, _ := model.BlockAttackers(c)
	var senders []ipset.Range
	if l := model.List(b.Exceptions); len(l) > 0 {
		contents := m.Contents(c)
		for _, n := range l {
			senders = append(senders, contents[n]...)
		}
		senders = ipset.Merge(senders)
	}
	book := m.rulebook(c)
	now := time.Now()
	return func(d Device, as []netip.Addr) bool {
		if d.Blocked.IsValid() {
			return slices.ContainsFunc(append(slices.Clone(as), d.Addr), func(a netip.Addr) bool { return ipset.Contains(senders, a) })
		}
		byRule := d.Reason != Manual
		if byRule && model.Bool(book.q.Monitor) {
			return true
		}
		o, over := book.override(d.MAC, as, d.Rule, now)
		return over && (byRule || o.Action == api.QuarantineOverrideActionExempt) || byRule && book.role(d.MAC, as) != ""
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
		if on && d.in(now) && !excepted(d, m.addresses(d)) {
			out[id] = d
		}
	}
	return out
}

// list needs m.mu.
func (m *Manager) list(in map[string]Device) []render.Isolated {
	out := []render.Isolated{}
	for _, id := range slices.Sorted(maps.Keys(in)) {
		out = append(out, render.Isolated{MAC: in[id].MAC, Addrs: slices.Clone(m.addresses(in[id])), Until: in[id].Until, Blocked: in[id].Blocked, Internet: in[id].Action == api.QuarantineActionRestrict})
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
	busy := len(m.held) > 0
	for _, d := range m.state {
		busy = busy || d.in(time.Now())
	}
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
		old, was := m.held[id]
		if !was && d.Blocked.IsValid() {
			senders = append(senders, d.Blocked)
		} else if !d.Blocked.IsValid() {
			// Also an address that the device got, or showed, later.
			as := slices.Clone(m.addresses(d))
			for _, a := range as {
				if !slices.Contains(m.ended[id], a) || was && old.level() != d.level() {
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
	maps.DeleteFunc(m.seen, func(id string, _ []netip.Addr) bool { return !m.state[id].in(time.Now()) })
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
		if d.MAC == "" || !d.in(now) {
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
	defer m.saveSightings(true)
	defer m.page.stop()
	for {
		m.page.keep(ctx, m)
		m.saveSightings(false)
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

// Event takes an entry of the traffic log. It never waits.
func (m *Manager) Event(e api.Event) {
	if e.Limit != nil && e.Source != nil {
		m.over(e)
		return
	}
	if e.Source == nil || e.Kind != api.EventKindIps && e.Kind != api.EventKindThreat && e.Kind != api.EventKindMalware {
		return
	}
	a, err := netip.ParseAddr(*e.Source)
	if err != nil {
		return
	}
	switch e.Kind {
	case api.EventKindThreat:
		if e.Action != nil && *e.Action == api.EventActionAlert {
			return // the list only writes to the log
		}
		// Threat blocking has an alert of its own, and so has the scanner.
		m.Report(Finding{Addr: a, Reason: Threat, quiet: true, Text: fmt.Sprintf("Tried to reach %s, which is on the list %s", model.Str(e.Destination), model.Str(e.List))})
		return
	case api.EventKindMalware:
		text := fmt.Sprintf("Transferred a file with %s from %s", cmp.Or(model.Str(e.Signature), "malware"), cmp.Or(model.Str(e.ServerName), model.Str(e.Destination)))
		if e.Action != nil && *e.Action == api.EventActionBlock {
			text += ". It was stopped"
		}
		m.Report(Finding{Addr: a, Reason: Malware, quiet: true, Text: text})
		return
	}
	if e.Severity == nil {
		return
	}
	m.mu.Lock()
	b, blocks := model.BlockAttackers(m.c)
	m.mu.Unlock()
	major := model.Severe(*e.Severity, "major")
	if !major && m.isUplink(model.Str(e.In)) {
		return // the internet is full of them
	}
	f := Finding{
		Addr: a, Reason: Attack, stopped: e.Action != nil && *e.Action == api.EventActionBlock, quiet: !major,
		block:    blocks && major && model.Blocks(b, api.BlockAttackersReasonsAttack),
		severity: *e.Severity, category: model.Str(e.Category),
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
	if i < 0 || m.isUplink(model.Str(e.In)) {
		return
	}
	text, reason := Over(gs[i], *e.Limit), Flood
	if *e.Limit == api.EventLimitScan {
		reason = Scan
	}
	m.Report(Finding{Addr: a, Reason: reason, Text: text, kind: "behaviour", stopped: true, quiet: reason == Flood && !gs[i].Blocks()})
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
	m.Report(Finding{Addr: from, Reason: Decoy, Text: text})
}

// Asked takes a device that asks for names in a suspicious way.
func (m *Manager) Asked(from netip.Addr, text string) {
	m.Report(Finding{Addr: from, Reason: Dns, Text: text})
}

// Unusual takes unusual behaviour of a device. check is the trigger that rules
// may have for it. quiet means that people know already.
func (m *Manager) Unusual(from netip.Addr, check, text string, quiet bool) {
	m.Report(Finding{Addr: from, Reason: check, Text: text, kind: "behaviour", quiet: quiet})
}

// Joined takes a device that was never here before.
func (m *Manager) Joined(a netip.Addr, text string) {
	m.Report(Finding{Addr: a, Reason: NewDevice, Text: text, quiet: true})
}

type placed struct {
	Place
	at time.Time
}

// place finds where an address is, and remembers it for a moment, because many
// findings are about the same one.
func (m *Manager) place(ctx context.Context, a netip.Addr) Place {
	now := time.Now()
	if p, ok := m.places[a]; ok && now.Sub(p.at) < tick {
		return p.Place
	}
	p, err := m.Find(ctx, a)
	if err != nil {
		p.Outside = true // no way back, so nobody inside
	}
	if len(m.places) >= 1000 {
		clear(m.places)
	}
	m.places[a] = placed{p, now}
	return p
}

// also finds the other addresses of a device, because what the configuration
// says about one of them holds for the device.
func (m *Manager) also(ctx context.Context, mac string, a netip.Addr) []netip.Addr {
	if mac == "" {
		return nil
	}
	if now := time.Now(); now.Sub(m.nearAt) >= tick {
		ns, err := m.Neighbours(ctx)
		if err != nil {
			slog.Warn("cannot look for the addresses of a device", "error", err)
			return nil
		}
		m.near, m.nearAt = ns, now
	}
	var out []netip.Addr
	for _, n := range m.near {
		if n.MAC == mac && n.Addr != a && !n.Addr.IsLinkLocalUnicast() {
			out = append(out, n.Addr)
		}
	}
	return out
}

func (m *Manager) judge(ctx context.Context, f Finding) {
	p := m.place(ctx, f.Addr)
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
	// Neighbours on the line to the internet are no devices of ours either.
	if p.Outside || p.Own || p.Gateway || m.isUplink(p.Interface) {
		return
	}
	s := Sighting{Time: time.Now().UTC(), Count: 1, ID: cmp.Or(p.MAC, f.Addr.String()), MAC: p.MAC, Addr: f.Addr, Interface: p.Interface,
		Reason: f.Reason, Severity: f.severity, Category: f.category, Text: f.Text}
	s.Also = m.also(ctx, p.MAC, f.Addr)
	if m.Who != nil {
		s.User, s.Groups = m.Who(f.Addr)
	}
	lately := m.record(s)
	q, on := model.Quarantine(c)
	if !on {
		return
	}
	v, ok := m.rulebook(c).judge(lately[len(lately)-1], lately)
	if !ok {
		return
	}
	if v.action == api.QuarantineActionAlert || model.Bool(q.Monitor) {
		m.onlyAlert(s, f, v)
		return
	}
	m.mu.Lock()
	old := m.state[s.ID]
	m.mu.Unlock()
	now := time.Now()
	n := old.repeats(now)
	if old.in(now) || old.asks(now) {
		n-- // it is still the same time
	}
	d := Device{Rule: v.rule.Name, Action: v.action, Minutes: int(duration(q, v.rule, max(n, 0)) / time.Minute)}
	if model.Bool(v.rule.Approval) {
		if old.in(now) {
			d.Action = old.level() // nobody has to be asked to let it go on
		} else {
			d.Waiting = true
		}
	}
	if _, err := m.put(c, f, p, d); err != nil {
		slog.Info("a device is not put in quarantine", "address", f.Addr, "reason", err)
	}
}

var levels = []api.QuarantineAction{api.QuarantineActionAlert, api.QuarantineActionRestrict, api.QuarantineActionIsolate, api.QuarantineActionDisconnect}

// stronger compares how much two actions cut off.
func stronger(a, b api.QuarantineAction) int {
	return cmp.Compare(slices.Index(levels, a), slices.Index(levels, b))
}

// what each action does, after "would" and after "is".
var (
	would = map[api.QuarantineAction]string{api.QuarantineActionRestrict: "restrict it to the internet", api.QuarantineActionIsolate: "isolate it", api.QuarantineActionDisconnect: "isolate it, also at switches and access points"}
	is    = map[api.QuarantineAction]string{api.QuarantineActionRestrict: "restricted to the internet", api.QuarantineActionIsolate: "in quarantine", api.QuarantineActionDisconnect: "in quarantine, also at switches and access points"}
)

// onlyAlert tells about a rule that leaves the device alone.
func (m *Manager) onlyAlert(s Sighting, f Finding, v verdict) {
	now := time.Now()
	maps.DeleteFunc(m.told, func(_ string, t time.Time) bool { return now.Sub(t) >= alertEvery })
	key := "rule " + v.rule.Name + " " + s.ID
	if _, ok := m.told[key]; ok {
		return
	}
	m.told[key] = now
	text := fmt.Sprintf("%s matches the quarantine rule %s", m.name(Device{ID: s.ID, MAC: s.MAC, Addr: s.Addr}), v.rule.Name)
	switch {
	case v.limited != "":
		text += ", which only alerts here (" + v.limited + ")"
	case v.action != api.QuarantineActionAlert:
		text += ", which would " + would[v.action] + " without monitor mode"
	}
	text += ". " + f.Text
	if !m.Leads() {
		return
	}
	if f.quiet || v.count > 1 || v.action != api.QuarantineActionAlert || v.limited != "" {
		events.Publish("quarantine-alert", s.ID, text)
	} else {
		m.Note("quarantine-alert", s.ID, text) // there is an alert about the finding already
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

// put brings a device into quarantine, makes its time there longer, or asks
// for it. want has the action, the time and whether somebody has to approve.
func (m *Manager) put(c model.Config, f Finding, p Place, want Device) (Device, error) {
	d, news, err := m.enter(c, f, p, want)
	if news != "" {
		kind := "quarantine"
		if d.Waiting {
			kind = "quarantine-approval"
		}
		events.Publish(kind, d.ID, news)
	}
	return d, err
}

// enter does the work of put, and returns what to tell people.
func (m *Manager) enter(c model.Config, f Finding, p Place, want Device) (Device, string, error) {
	d := want
	d.ID, d.MAC, d.Addr, d.Interface, d.Reason, d.Text = cmp.Or(p.MAC, f.Addr.String()), p.MAC, f.Addr, p.Interface, f.Reason, f.Text
	switch {
	case p.Own:
		return Device{}, "", refuse("%s belongs to the firewall itself", f.Addr)
	case p.Gateway:
		return Device{}, "", refuse("%s is a router that the firewall uses, so everything behind it would be cut off", f.Addr)
	case !slices.Contains(model.QuarantineInterfaces(c), p.Interface):
		return Device{}, "", refuse("%s is not in a zone that you chose for quarantine", f.Addr)
	case m.excepted(c)(d, []netip.Addr{f.Addr}):
		return Device{}, "", refuse("an override exempts %s", f.Addr)
	}
	d, same, err := m.keep(d, time.Duration(d.Minutes)*time.Minute)
	if err != nil || same {
		return d, "", err
	}
	text := ""
	if d.By != "" {
		text = d.By + ": "
	}
	text += d.Text
	if d.Rule != "" {
		text += ". Rule " + d.Rule
	}
	if d.Waiting {
		return d, fmt.Sprintf("%s needs a decision: the rule %s would %s. %s", m.name(d), d.Rule, would[d.level()], d.Text), nil
	}
	return d, fmt.Sprintf("%s is %s until %s. %s", m.name(d), is[d.level()], d.Until.In(model.Location(c)).Format("2006-01-02 15:04"), text), nil
}

// keep writes d down for a time that starts now. same reports that this is no
// news, because it was there already in the same way.
func (m *Manager) keep(d Device, long time.Duration) (_ Device, same bool, _ error) {
	now := time.Now().UTC()
	d.Since, d.Until, d.Changed = now, now.Add(long), now
	if d.Waiting {
		d.Until, d.Released = now.Add(patience), true
	}
	manual := d.Reason == Manual
	m.mu.Lock()
	defer m.mu.Unlock()
	old, known := m.state[d.ID]
	in := known && old.in(now)
	quiet := time.Duration(0)
	switch {
	case old.Waiting && old.EndedBy != "":
		quiet = calmDeclined
	case old.Released && !old.Waiting:
		quiet = calm
	}
	if in {
		d.Past = old.Past
	}
	switch {
	case !manual && known && now.Sub(old.Changed) < quiet:
		return Device{}, false, refuse("somebody released %s a short time ago", d.Addr)
	case !manual && d.Waiting && old.asks(now):
		return old, true, nil
	case !manual && in && stronger(d.level(), old.level()) > 0:
		// Worse than what it is there for.
		d.Since = old.Since
		if old.Until.After(d.Until) {
			d.Until = old.Until
		}
		in = false
	case !manual && in && d.Until.Sub(old.Until) < time.Minute:
		return old, true, nil
	case in && !manual:
		// The first reason stays, and so does the person who did it.
		old.Until, old.Changed = d.Until, now
		d = old
	case in:
		d.Since = old.Since
		in = old.level() == d.level()
	case known && !d.Blocked.IsValid() && !old.asks(now):
		d.Past = old.earlier()
	case known:
		d.Past = old.Past
	}
	if !known && len(m.state) >= maxDevices {
		maps.DeleteFunc(m.state, func(_ string, d Device) bool { return !now.Before(d.Until) })
		if len(m.state) >= maxDevices {
			return Device{}, false, refuse("there are too many already")
		}
	}
	m.state[d.ID] = d
	if !(known && old.in(now)) && !d.Blocked.IsValid() {
		m.seen[d.ID] = []netip.Addr{d.Addr}
	}
	m.save()
	return d, in, nil
}

// ---- by hand ----

// Add puts a device in quarantine for a person. Without minutes the time in the
// settings counts, and without an action it is isolated.
func (m *Manager) Add(ctx context.Context, address string, minutes *int, action api.QuarantineAction, text, by string) (api.QuarantinedDevice, error) {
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
	d, err := m.put(c, Finding{Addr: a, Reason: Manual, Text: cmp.Or(text, "Put there by hand")}, p,
		Device{By: by, Action: cmp.Or(action, api.QuarantineActionIsolate), Minutes: int(long / time.Minute)})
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

// change finds devices by their ID or one of their addresses, and lets do change
// each. It tells whether there was one.
func (m *Manager) change(device string, which func(Device) bool, do func(*Device)) (out Device, found bool) {
	id := cmp.Or(hardware(device), device)
	a, _ := netip.ParseAddr(device)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, d := range m.state {
		if d.Blocked.IsValid() || !which(d) || k != id && !(a.IsValid() && slices.Contains(m.addresses(d), a.Unmap())) {
			continue
		}
		do(&d)
		d.Changed = time.Now().UTC()
		m.state[k] = d
		out, found = d, true
	}
	if found {
		m.save()
	}
	return out, found
}

// Release lets a device go, or declines what a rule asks for.
func (m *Manager) Release(ctx context.Context, device, by string) error {
	now := time.Now().UTC()
	d, found := m.change(device, func(d Device) bool { return d.in(now) || d.asks(now) }, func(d *Device) {
		d.Released, d.Until, d.EndedBy = true, now, cmp.Or(by, "system")
	})
	if !found {
		return ErrNotFound
	}
	if d.Waiting {
		m.Note("quarantine-declined", d.ID, fmt.Sprintf("%s stays out of quarantine. %s declined what the rule %s asked for", m.name(d), d.EndedBy, d.Rule))
	}
	return m.refresh(ctx)
}

// Approve cuts a device off that a rule asked for.
func (m *Manager) Approve(ctx context.Context, device, by string) (api.QuarantinedDevice, error) {
	now := time.Now().UTC()
	d, found := m.change(device, func(d Device) bool { return d.asks(now) }, func(d *Device) {
		d.Waiting, d.Released, d.By, d.Since, d.Until = false, false, by, now, now.Add(time.Duration(d.Minutes)*time.Minute)
	})
	if !found {
		return api.QuarantinedDevice{}, ErrNotWaiting
	}
	m.mu.Lock()
	m.seen[d.ID] = []netip.Addr{d.Addr}
	c := m.c
	m.mu.Unlock()
	events.Publish("quarantine", d.ID, fmt.Sprintf("%s is %s until %s. %s approved the rule %s. %s", m.name(d), is[d.level()], d.Until.In(model.Location(c)).Format("2006-01-02 15:04"), by, d.Rule, d.Text))
	return m.changed(ctx, d)
}

// Change gives a device in quarantine another time or action.
func (m *Manager) Change(ctx context.Context, device string, minutes *int, action api.QuarantineAction, by string) (api.QuarantinedDevice, error) {
	now := time.Now().UTC()
	d, found := m.change(device, func(d Device) bool { return d.in(now) }, func(d *Device) {
		if minutes != nil {
			d.Until = now.Add(time.Duration(*minutes) * time.Minute)
		}
		if action != "" {
			d.Action = action
		}
	})
	if !found {
		return api.QuarantinedDevice{}, ErrNotFound
	}
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	m.Note("quarantine-changed", d.ID, fmt.Sprintf("%s is %s until %s. %s changed it", m.name(d), is[d.level()], d.Until.In(model.Location(c)).Format("2006-01-02 15:04"), by))
	return m.changed(ctx, d)
}

func (m *Manager) changed(ctx context.Context, d Device) (api.QuarantinedDevice, error) {
	if err := m.refresh(ctx); err != nil {
		return api.QuarantinedDevice{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status(d), nil
}

// History lists earlier and current times in quarantine, the latest first, of
// one device or of all.
func (m *Manager) History(device string) []api.QuarantinePeriod {
	id := cmp.Or(hardware(device), device)
	a, _ := netip.ParseAddr(device)
	now := time.Now()
	out := []api.QuarantinePeriod{}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, d := range m.state {
		if d.Blocked.IsValid() || device != "" && k != id && d.Addr != a.Unmap() && !slices.Contains(m.addresses(d), a.Unmap()) {
			continue
		}
		for _, x := range append([]Device{d}, d.Past...) {
			s := m.status(x)
			p := api.QuarantinePeriod{Device: k, Addresses: s.Addresses, Reason: s.Reason, Rule: s.Rule, Action: s.Action, Text: s.Text, By: s.By, Since: s.Since, Until: s.Until}
			if x.EndedBy != "" {
				p.EndedBy = &x.EndedBy
			}
			switch {
			case x.asks(now):
				p.Outcome = api.QuarantinePeriodOutcomeWaiting
			case x.Waiting && x.EndedBy != "":
				p.Outcome = api.QuarantinePeriodOutcomeDeclined
			case x.Waiting:
				p.Outcome = api.QuarantinePeriodOutcomeUnanswered
			case x.Released:
				p.Outcome = api.QuarantinePeriodOutcomeReleased
			case x.in(now):
				p.Outcome = api.QuarantinePeriodOutcomeActive
			default:
				p.Outcome = api.QuarantinePeriodOutcomeExpired
			}
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(x, y api.QuarantinePeriod) int {
		return cmp.Or(y.Since.Compare(x.Since), strings.Compare(x.Device, y.Device))
	})
	return out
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
	out := api.QuarantinedDevice{Id: d.ID, Addresses: []string{}, Reason: d.Reason, Text: d.Text, Action: d.level(), Since: d.Since, Until: d.Until}
	if n := len(d.Past); n > 0 {
		out.Earlier = &n
	}
	as := []netip.Addr{d.Addr}
	if !d.Released && len(m.seen[d.ID]) > 0 && d.Since.Equal(m.state[d.ID].Since) {
		as = m.seen[d.ID]
	}
	for _, a := range as {
		out.Addresses = append(out.Addresses, a.String())
	}
	for _, x := range []struct {
		to   **string
		from string
	}{{&out.Mac, d.MAC}, {&out.Interface, d.Interface}, {&out.By, d.By}, {&out.Rule, d.Rule}} {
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
	out := api.QuarantineStatus{Enabled: on, Devices: []api.QuarantinedDevice{}, Waiting: []api.QuarantinedDevice{}, Rules: []api.QuarantineRuleStatus{}, Protected: []api.ProtectedDevice{}, Starter: model.StarterRules()}
	if !on {
		return out
	}
	book := m.rulebook(c)
	out.Monitor, out.Rules = model.Bool(book.q.Monitor), m.ruleStatus(book)
	for _, p := range book.protected {
		x := api.ProtectedDevice{Address: p.MAC, Name: p.Name, Role: p.Role}
		if p.Addr.IsValid() {
			x.Address = p.Addr.String()
		}
		out.Protected = append(out.Protected, x)
	}
	excepted := m.excepted(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.active(c, excepted, time.Now()) {
		if !d.Blocked.IsValid() {
			out.Devices = append(out.Devices, m.status(d))
		}
	}
	for _, d := range m.state {
		if d.asks(time.Now()) && !out.Monitor {
			out.Waiting = append(out.Waiting, m.status(d))
		}
	}
	for _, l := range [][]api.QuarantinedDevice{out.Devices, out.Waiting} {
		slices.SortFunc(l, func(a, b api.QuarantinedDevice) int {
			return cmp.Or(b.Since.Compare(a.Since), strings.Compare(a.Id, b.Id))
		})
	}
	return out
}

// Which returns the end of a connection that c has in quarantine, or an invalid
// address. internet means that it may still use the internet. mac is that of the
// sender, if known.
func (m *Manager) Which(c model.Config, mac string, from, to netip.Addr) (end netip.Addr, internet bool) {
	if _, on := model.Quarantine(c); !on {
		return netip.Addr{}, false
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
			return from, d.level() == api.QuarantineActionRestrict
		}
		if slices.Contains(as, to) {
			other, internet = to, d.level() == api.QuarantineActionRestrict
		}
	}
	return other, internet
}
