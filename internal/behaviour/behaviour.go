// Package behaviour learns what each device inside usually does, and notices
// when it does something else.
package behaviour

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// A device that stays in few countries is steady, and one more is news.
	// Computers and phones go everywhere, so there it takes some data.
	fewCountries = 8
	settling     = 48 * time.Hour
	muchAbroad   = 20 << 20

	// Below these amounts nothing is far more than usual.
	leastHour = 200 << 20
	leastDay  = 1 << 30
	farMore   = 5 // times what was usual

	// How many devices, and ports of one device, in one window are a scan.
	window       = 10 * time.Minute
	leastDevices = 20
	leastPorts   = 30
	manyMore     = 3
	// The same for a device that is not known yet.
	surelyDevices = 60
	surelyPorts   = 100

	keepDays     = 35
	keepDevice   = 60 * 24 * time.Hour
	keepFinding  = 30 * 24 * time.Hour
	maxDevices   = 3000
	maxContacts  = 1000 // devices or ports of one device in a window
	maxAll       = 100_000
	againAlert   = 24 * time.Hour
	againReport  = time.Minute
	saveEvery    = 10 * time.Minute
	secondsOfDay = 24 * 3600
)

// The ports that malware tries on addresses all over the internet.
var spreading = []int{22, 23, 445, 1433, 2323, 3306, 3389, 5555, 5900, 7547}

// ErrNotFound is returned for something that is not in the list.
var ErrNotFound = errors.New("there is no such entry")

// Usual is what was the most in some time.
type Usual struct {
	Hour     int64 `json:"hour,omitempty"` // bytes sent to the internet
	Day      int64 `json:"day,omitempty"`
	Contacts int   `json:"contacts,omitempty"` // devices in a window
	Ports    int   `json:"ports,omitempty"`    // of one device in a window
}

func (u *Usual) raise(o Usual) {
	u.Hour, u.Day = max(u.Hour, o.Hour), max(u.Day, o.Day)
	u.Contacts, u.Ports = max(u.Contacts, o.Contacts), max(u.Ports, o.Ports)
}

// Day is what a device did in a day. Day in Usual is all that it sent.
type Day struct {
	Day int64 `json:"n"` // since 1970
	Usual
	Odd     bool `json:"odd,omitempty"`     // more was sent than usual, so it says nothing about that
	Watched bool `json:"watched,omitempty"` // contacts were counted, which reports do not
}

// Country is one where a device was.
type Country struct {
	First time.Time `json:"first"`
	Sent  int64     `json:"sent,omitempty"` // in the first day
	Late  bool      `json:"late,omitempty"` // the device was known by then
	Odd   bool      `json:"odd,omitempty"`
}

// Profile is what is known about a device.
type Profile struct {
	Name      string              `json:"name,omitempty"`
	Addr      netip.Addr          `json:"addr,omitzero"`
	First     time.Time           `json:"first"`
	Last      time.Time           `json:"last"`
	Countries map[string]*Country `json:"countries,omitempty"`
	Days      []*Day              `json:"days,omitempty"`
	Accepted  Usual               `json:"accepted,omitzero"` // that somebody called normal
	Hour      int64               `json:"hour,omitempty"`    // the one that Sent is about
	Sent      int64               `json:"sent,omitempty"`
}

// Finding is something unusual.
type Finding struct {
	Device   string     `json:"device"`
	Name     string     `json:"name,omitempty"`
	Addr     netip.Addr `json:"addr"`
	Check    string     `json:"check"`
	Country  string     `json:"country,omitempty"`
	Text     string     `json:"text"`
	First    time.Time  `json:"first"`
	Last     time.Time  `json:"last"`
	Told     time.Time  `json:"told"`
	Reached  Usual      `json:"reached,omitzero"`
	Accepted bool       `json:"accepted,omitempty"`
	Changed  time.Time  `json:"changed"`
}

// State is everything that is kept. The members of a cluster share it.
type State struct {
	Devices  map[string]*Profile `json:"devices"`
	Findings map[string]*Finding `json:"findings"`
	Seeded   bool                `json:"seeded"` // from the reports
}

// contacts are what a device tried to reach in the current window.
type contacts struct {
	peers map[netip.Addr]map[int]struct{}
	size  int
	odd   bool
}

// Manager watches the devices.
type Manager struct {
	// Tell gets each finding again while it goes on. quiet means that people
	// were told already.
	Tell func(from netip.Addr, check, text string, quiet bool)

	file string
	now  func() time.Time

	mu       sync.Mutex
	on       bool
	c        api.Behaviour
	excepted func(device string, a netip.Addr) bool
	inside   []string // interfaces where questions for addresses count
	state    State
	window   int64
	contacts map[string]*contacts
	all      int
	saved    time.Time
	shared   []byte // the state as it was saved last
}

// Flow is a part of a connection that a device opened.
type Flow struct {
	At             time.Time
	Device, Name   string
	Addr, Peer     netip.Addr
	Outward        bool // to the internet, and not to a device inside
	Country        string
	Protocol       string
	Port           int
	New            bool // the first part
	Sent, Received int64
}

func newState() State { return State{Devices: map[string]*Profile{}, Findings: map[string]*Finding{}} }

func (m *Manager) checks(check api.BehaviourChecks) bool {
	l := model.List(m.c.Checks)
	return len(l) == 0 || slices.Contains(l, check)
}

func dayOf(t time.Time) int64 { return t.Unix() / secondsOfDay }

// profile finds or begins what is known about a device. It needs m.mu.
func (m *Manager) profile(device, name string, a netip.Addr, at time.Time) *Profile {
	p := m.state.Devices[device]
	if p == nil {
		if len(m.state.Devices) >= maxDevices {
			// Phones that hide who they are leave many behind.
			maps.DeleteFunc(m.state.Devices, func(_ string, o *Profile) bool {
				return at.Sub(o.Last) > secondsOfDay*time.Second && !m.known(o, dayOf(at))
			})
			if len(m.state.Devices) >= maxDevices {
				return nil
			}
		}
		p = &Profile{First: at, Countries: map[string]*Country{}}
		m.state.Devices[device] = p
	}
	p.Name, p.Addr = cmp.Or(name, p.Name), a
	if at.After(p.Last) {
		p.Last = at
	}
	return p
}

func (p *Profile) day(n int64) *Day {
	if l := len(p.Days); l > 0 && p.Days[l-1].Day >= n {
		return p.Days[l-1]
	}
	d := &Day{Day: n}
	p.Days = append(slices.DeleteFunc(p.Days, func(d *Day) bool { return d.Day <= n-keepDays }), d)
	return d
}

// before counts the days before n on which the device was in use.
func (p *Profile) before(n int64, watched bool) int {
	c := 0
	for _, d := range p.Days {
		if d.Day < n && (d.Watched || !watched) {
			c++
		}
	}
	return c
}

func (m *Manager) known(p *Profile, today int64) bool {
	return p.before(today, false) >= model.LearnDays(m.c)
}

// usual is the most on the days before n.
func (p *Profile) usual(n int64) Usual {
	u := p.Accepted
	for _, d := range p.Days {
		if d.Day >= n {
			continue
		}
		x := d.Usual
		if d.Odd {
			x.Hour, x.Day = 0, 0
		}
		u.raise(x)
	}
	return u
}

// steady says whether a device stays in the countries that it knows.
func (p *Profile) steady(now time.Time) bool {
	late := 0
	for _, c := range p.Countries {
		if c.First.Sub(p.First) > settling && now.Sub(c.First) < keepFinding {
			late++
		}
	}
	return len(p.Countries) <= fewCountries && late <= 1
}

// usually lists the countries of a device without the unusual ones.
func (p *Profile) usually() []string {
	out := []string{}
	for x, c := range p.Countries {
		if !c.Odd {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}

// Flow learns from a part of a connection, and judges it.
func (m *Manager) Flow(f Flow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		return
	}
	p := m.profile(f.Device, f.Name, f.Addr, f.At)
	if p == nil {
		return
	}
	if f.Outward {
		m.volume(f.Device, p, f)
		m.country(f.Device, p, f)
	}
	if f.New {
		m.contact(f.Device, p, f)
	}
}

// Refused learns of a connection that a policy did not let through.
func (m *Manager) Refused(f Flow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		return
	}
	if p := m.profile(f.Device, f.Name, f.Addr, f.At); p != nil {
		m.contact(f.Device, p, f)
	}
}

func (m *Manager) volume(device string, p *Profile, f Flow) {
	today := dayOf(f.At)
	d := p.day(today)
	if h := f.At.Unix() / 3600; h != p.Hour {
		p.Hour, p.Sent = h, 0
	}
	p.Sent += f.Sent
	d.Usual.Day += f.Sent
	d.Hour = max(d.Hour, p.Sent)
	if !m.checks(api.BehaviourChecksVolume) || !m.known(p, today) || m.isExcepted(device, p.Addr) {
		return
	}
	u := p.usual(today)
	n, most, span := p.Sent, u.Hour, "hour"
	if n <= max(leastHour, farMore*most) {
		n, most, span = d.Usual.Day, u.Day, "day"
		if n <= max(leastDay, farMore*most) {
			return
		}
	}
	d.Odd = true
	before := "It sent nothing before"
	if most > 0 {
		before = "The most in " + article(span) + " so far was " + size(most)
	}
	m.find(device, p, "", api.BehaviourChecksVolume, f.At, Usual{Hour: p.Sent, Day: d.Usual.Day},
		fmt.Sprintf("%s sent %s to the internet in %s. %s", p.who(), size(n), article(span), before))
}

func article(span string) string {
	if span == "hour" {
		return "an hour"
	}
	return "a " + span
}

func (m *Manager) country(device string, p *Profile, f Flow) {
	// Time and name servers are wherever a pool happens to have one, and a
	// connection without an answer is none.
	if f.Country == "" || f.Port == 53 || f.Port == 123 || f.Port == 0 || f.Sent == 0 || f.Received == 0 {
		return
	}
	known := m.known(p, dayOf(f.At))
	c := p.Countries[f.Country]
	news := c == nil
	if news {
		steady := p.steady(f.At)
		c = &Country{First: f.At, Late: known}
		p.Countries[f.Country] = c
		c.Odd = known && steady
	}
	if f.At.Sub(c.First) < secondsOfDay*time.Second {
		c.Sent += f.Sent
		if c.Late && c.Sent >= muchAbroad {
			c.Odd = true
		}
	}
	if !c.Odd || !m.checks(api.BehaviourChecksCountry) {
		return
	}
	if m.isExcepted(device, p.Addr) {
		c.Odd, c.Late = false, false
		return
	}
	text := fmt.Sprintf("%s connected to %s for the first time (%s, %s %d)", p.who(), place(f.Country), f.Peer, f.Protocol, f.Port)
	if c.Sent >= muchAbroad {
		text = fmt.Sprintf("%s sent %s to %s, where it never was before (%s, %s %d)", p.who(), size(c.Sent), place(f.Country), f.Peer, f.Protocol, f.Port)
	}
	var others []string
	for _, x := range p.usually() {
		others = append(others, place(x))
	}
	if slices.Sort(others); len(others) > 0 && len(others) <= 4 {
		text += ". So far it only used " + strings.Join(others, ", ")
	}
	m.find(device, p, f.Country, api.BehaviourChecksCountry, f.At, Usual{}, text)
}

var regions = display.English.Regions()

func place(code string) string {
	if r, err := language.ParseRegion(code); err == nil {
		if n := regions.Name(r); n != "" {
			return n
		}
	}
	return code
}

// settle ends a window. It needs m.mu.
func (m *Manager) settle(next int64) {
	for device, c := range m.contacts {
		if p := m.state.Devices[device]; p != nil {
			d := p.day(m.window * int64(window/time.Second) / secondsOfDay)
			d.Watched = true
			if !c.odd {
				u := Usual{Contacts: len(c.peers)}
				for _, ports := range c.peers {
					u.Ports = max(u.Ports, len(ports))
				}
				d.raise(u)
			}
		}
	}
	m.contacts, m.all, m.window = map[string]*contacts{}, 0, next
}

func (m *Manager) contact(device string, p *Profile, f Flow) {
	if f.Peer.IsMulticast() || f.Outward && !slices.Contains(spreading, f.Port) {
		return
	}
	if w := f.At.Unix() / int64(window/time.Second); w > m.window {
		m.settle(w)
	}
	c := m.contacts[device]
	if c == nil {
		c = &contacts{peers: map[netip.Addr]map[int]struct{}{}}
		m.contacts[device] = c
	}
	ports := c.peers[f.Peer]
	if _, seen := ports[f.Port]; !seen && c.size < maxContacts && m.all < maxAll {
		if ports == nil {
			ports = map[int]struct{}{}
			c.peers[f.Peer] = ports
		}
		ports[f.Port] = struct{}{}
		c.size++
		m.all++
	}
	if !m.checks(api.BehaviourChecksScan) {
		return
	}
	today := dayOf(f.At)
	devices, each, u := surelyDevices, surelyPorts, p.usual(today)
	if p.before(today, true) >= model.LearnDays(m.c) {
		devices, each = leastDevices, leastPorts
	}
	var text string
	switch {
	case len(c.peers) >= max(devices, manyMore*u.Contacts):
		text = fmt.Sprintf("%s tried %d addresses within ten minutes, as malware does that wants to spread", p.who(), len(c.peers))
	case len(ports) >= max(each, manyMore*u.Ports):
		text = fmt.Sprintf("%s tried %d ports of %s within ten minutes, as somebody does who looks for a way in", p.who(), len(ports), f.Peer)
	default:
		return
	}
	if m.isExcepted(device, p.Addr) {
		return
	}
	c.odd = true
	m.find(device, p, "", api.BehaviourChecksScan, f.At, Usual{Contacts: len(c.peers), Ports: len(ports)}, text)
}

func (m *Manager) isExcepted(device string, a netip.Addr) bool {
	return m.excepted != nil && m.excepted(device, a)
}

func (p *Profile) who() string { return cmp.Or(p.Name, "This device") }

// find notes something unusual, or that it goes on. It needs m.mu.
func (m *Manager) find(device string, p *Profile, country string, check api.BehaviourChecks, at time.Time, reached Usual, text string) {
	id := strings.Trim(string(check)+"-"+strings.ToLower(country), "-") + "-" + device
	f := m.state.Findings[id]
	news := f == nil || f.Accepted || at.Sub(f.Last) > keepFinding
	if news {
		f = &Finding{Device: device, Check: string(check), Country: country, First: at}
		m.state.Findings[id] = f
	}
	f.Reached.raise(reached)
	if !news && at.Sub(f.Last) < againReport {
		return
	}
	f.Name, f.Addr, f.Text, f.Last, f.Changed = p.Name, p.Addr, text, at, at
	// A country is news once. The rest is, when it does not end.
	tell := news || check != api.BehaviourChecksCountry && at.Sub(f.Told) >= againAlert
	if tell {
		f.Told = at
	}
	if m.Tell != nil {
		m.Tell(p.Addr, string(check), text, !tell)
	}
}

// Accept makes a finding normal for its device, and returns it.
func (m *Manager) Accept(id string) (Finding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.state.Findings[id]
	if f == nil || f.Accepted {
		return Finding{}, ErrNotFound
	}
	f.Accepted, f.Changed = true, m.now()
	if p := m.state.Devices[f.Device]; p != nil {
		p.Accepted.raise(f.Reached)
		if c := p.Countries[f.Country]; c != nil {
			c.Odd, c.Late = false, false
		}
		p.Last = m.now() // the newer one counts in a cluster
	}
	m.save()
	return *f, nil
}

// Forget begins anew with a device.
func (m *Manager) Forget(device string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.state.Devices[device]
	if p == nil {
		return ErrNotFound
	}
	now := m.now()
	m.state.Devices[device] = &Profile{Name: p.Name, Addr: p.Addr, First: now, Last: now, Countries: map[string]*Country{}}
	delete(m.contacts, device)
	for _, f := range m.state.Findings {
		if f.Device == device && !f.Accepted {
			f.Accepted, f.Changed = true, now
		}
	}
	m.save()
	return nil
}

// Status tells what was found and what is usual.
func (m *Manager) Status() api.BehaviourStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := api.BehaviourStatus{Enabled: m.on, LearnDays: model.LearnDays(m.c), Findings: []api.BehaviourFinding{}, Devices: []api.BehaviourDevice{}}
	name := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	now := m.now()
	for id, f := range m.state.Findings {
		if !f.Accepted && now.Sub(f.Last) < keepFinding {
			out.Findings = append(out.Findings, api.BehaviourFinding{Id: id, Device: f.Device, Name: name(f.Name), Address: f.Addr.String(), Check: api.BehaviourFindingCheck(f.Check), Text: f.Text, First: f.First, Last: f.Last})
		}
	}
	slices.SortFunc(out.Findings, func(a, b api.BehaviourFinding) int {
		return cmp.Or(b.Last.Compare(a.Last), strings.Compare(a.Id, b.Id))
	})
	today := dayOf(now)
	for id, p := range m.state.Devices {
		u := p.usual(today + 1)
		out.Devices = append(out.Devices, api.BehaviourDevice{Device: id, Name: name(p.Name), Address: p.Addr.String(), Known: m.known(p, today), Days: p.before(today+1, false),
			Since: p.First, Last: p.Last, Countries: p.usually(), HourBytes: u.Hour, DayBytes: u.Day, Contacts: u.Contacts})
	}
	slices.SortFunc(out.Devices, func(a, b api.BehaviourDevice) int {
		return cmp.Or(strings.Compare(strings.ToLower(model.Str(a.Name)), strings.ToLower(model.Str(b.Name))), strings.Compare(a.Device, b.Device))
	})
	return out
}

func size(n int64) string {
	if n >= 1e9 {
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	}
	if n >= 1e6 {
		return fmt.Sprintf("%d MB", n/1e6)
	}
	return fmt.Sprintf("%d kB", (n+999)/1000)
}
