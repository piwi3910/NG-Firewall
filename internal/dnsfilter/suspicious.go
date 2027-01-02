package dnsfilter

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// The questions that devices asked are in the log of the filter. Two things in
// them need no list to be noticed. A tunnel hides data in names, so one device
// asks for many different names below one domain. Malware that looks for its
// master tries many random domains, most of which do not exist.
const (
	readEvery = 10 * time.Second
	late      = 30 * time.Second // the engine hands in its log with a delay
	maxPages  = 20               // of 1000 questions for each look
	window    = 10 * time.Minute

	tunnelNames  = 60   // different names below one domain in a window
	tunnelBytes  = 3000 // of all these names together
	tunnelLength = 30   // of one of them on average

	randomNames = 20 // domains that do not exist and look random in a window

	maxFlows   = 20000
	maxSamples = 3
	maxFinds   = 500
	keepFinds  = 30 * 24 * time.Hour

	defaultStop = 24 // hours
)

// talkative are domains of well-known makers whose programs ask for many
// different long names, such as to look up a file or to measure a connection.
var talkative = map[string]bool{
	"akamaihd.net": true, "akstat.io": true, "amazonaws.com": true, "barracudabrts.com": true, "e5.sk": true, "fbcdn.net": true,
	"go-mpulse.net": true, "googlesyndication.com": true, "googlevideo.com": true, "gstatic.com": true, "mcafee.com": true,
	"msedge.net": true, "nflxvideo.net": true, "office.com": true, "senderbase.org": true, "sophosxl.net": true, "spamhaus.org": true,
	"surbl.org": true, "trendmicro.com": true, "uribl.com": true, "windows.net": true,
}

// usual are the kinds of questions that programs ask all the time. Tunnels
// prefer others, whose answers carry more.
var usual = map[string]bool{"A": true, "AAAA": true, "HTTPS": true, "SVCB": true, "PTR": true, "NS": true, "SOA": true, "DS": true, "DNSKEY": true}

// asked is a question in the log of the filter.
type asked struct {
	Time   time.Time `json:"time"`
	Client string    `json:"client"`
	Name   string    `json:"name"`
	Type   string    `json:"qtype"`
	Code   string    `json:"rcode"`
	Filter string    `json:"filter"`
}

type flowKey struct{ client, domain string }

// flow is what one device asked about one domain in a window. For random
// names, there is one for each device without a domain.
type flow struct {
	start   time.Time
	names   map[uint64]struct{}
	bytes   int
	odd     int // names with an unusual kind of question
	random  int
	samples []string
}

// detector looks for suspicious questions. It has no lock of its own.
type detector struct {
	seed   maphash.Seed
	flows  map[flowKey]*flow
	seen   map[uint64]time.Time // questions that were counted, because looks overlap
	newest time.Time
}

func newDetector() *detector {
	return &detector{seed: maphash.MakeSeed(), flows: map[flowKey]*flow{}, seen: map[uint64]time.Time{}}
}

// within reports whether name is domain or below it.
func within(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// split gives the domain that somebody registered, and what is in front of it.
func split(name string) (front, base string) {
	base, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return "", ""
	}
	return strings.TrimSuffix(strings.TrimSuffix(name, base), "."), base
}

// sounds are letters that languages write together for one sound.
var sounds = strings.NewReplacer("sch", "s", "ch", "s", "ck", "k", "cz", "s", "ng", "n", "ph", "f", "rz", "s", "sh", "s", "st", "s", "sz", "s", "th", "s")

// looksRandom reports whether nobody would choose this name for a domain. It
// sees most names made of random letters, but not those made of words.
func looksRandom(label string) bool {
	if len(label) < 7 || strings.HasPrefix(label, "xn--") {
		return false
	}
	letters, vowels, run, longest, changes := 0, 0, 0, 0, 0
	digit := false
	for i, r := range sounds.Replace(label) {
		d := r >= '0' && r <= '9'
		if i > 0 && d != digit {
			changes++
		}
		digit = d
		if r < 'a' || r > 'z' {
			run = 0
			continue
		}
		letters++
		if strings.ContainsRune("aeiouy", r) {
			vowels++
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	return longest >= 5 || changes >= 4 || letters >= 7 && vowels*6 < letters
}

func (d *detector) flow(k flowKey, at time.Time) *flow {
	f := d.flows[k]
	if f == nil || at.Sub(f.start) > window {
		if f == nil && len(d.flows) >= maxFlows {
			return nil
		}
		f = &flow{start: at, names: map[uint64]struct{}{}}
		d.flows[k] = f
	}
	return f
}

// add counts a name and reports whether it is new.
func (f *flow) add(h uint64, name string) bool {
	if _, ok := f.names[h]; ok {
		return false
	}
	f.names[h] = struct{}{}
	if len(f.samples) < maxSamples {
		f.samples = append(f.samples, name)
	}
	return true
}

// look counts questions, and returns what is suspicious in them. Names below
// ignore are none of our business.
func (d *detector) look(questions []asked, ignore []string) []api.DnsFind {
	found := map[flowKey]api.DnsFind{}
	slices.SortFunc(questions, func(a, b asked) int { return a.Time.Compare(b.Time) })
	for _, q := range questions {
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		id := maphash.String(d.seed, fmt.Sprint(q.Time.UnixNano(), " ", q.Client, " ", name, " ", q.Type))
		if _, ok := d.seen[id]; ok {
			continue
		}
		d.seen[id] = q.Time
		if q.Time.After(d.newest) {
			d.newest = q.Time
		}
		if q.Filter == "blocked" || within(name, "arpa") || slices.ContainsFunc(ignore, func(i string) bool { return within(name, i) }) {
			continue
		}
		front, base := split(name)
		if base == "" || talkative[base] {
			continue
		}
		who := q.Client
		if a, err := netip.ParseAddr(who); err == nil {
			who = a.Unmap().String()
		}
		h := maphash.String(d.seed, name)
		if front != "" {
			k := flowKey{who, base}
			if f := d.flow(k, q.Time); f != nil {
				if f.add(h, name) {
					f.bytes += len(front)
					if !usual[q.Type] {
						f.odd++
					}
				}
				n := len(f.names)
				if n >= tunnelNames && f.bytes >= max(tunnelBytes, n*tunnelLength) || f.odd >= tunnelNames {
					found[k] = api.DnsFind{Kind: api.DnsFindKindTunnel, Device: who, Domain: &base, First: f.start, Last: q.Time, Names: n, Samples: slices.Clone(f.samples)}
				}
			}
		}
		if q.Code == "NXDOMAIN" {
			label, _, _ := strings.Cut(base, ".")
			if !looksRandom(label) {
				continue
			}
			k := flowKey{who, ""}
			if f := d.flow(k, q.Time); f != nil {
				if f.add(maphash.String(d.seed, base), base) {
					f.random++
				}
				if f.random >= randomNames {
					found[k] = api.DnsFind{Kind: api.DnsFindKindRandomNames, Device: who, First: f.start, Last: q.Time, Names: f.random, Samples: slices.Clone(f.samples)}
				}
			}
		}
	}
	for k, f := range d.flows {
		if d.newest.Sub(f.start) > window {
			delete(d.flows, k)
		}
	}
	for id, at := range d.seen {
		if d.newest.Sub(at) > 2*late {
			delete(d.seen, id)
		}
	}
	out := make([]api.DnsFind, 0, len(found))
	for _, f := range found {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b api.DnsFind) int {
		return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(model.Str(a.Domain), model.Str(b.Domain)))
	})
	return out
}

// suspicion is what the settings say about suspicious questions.
func suspicion(f *api.DnsFilter) (action api.DnsSuspiciousAction, stop time.Duration) {
	action, hours := api.DnsSuspiciousActionAlert, defaultStop
	if f == nil {
		return api.DnsSuspiciousActionOff, 0
	}
	if s := f.Suspicious; s != nil {
		if s.Action != nil && *s.Action != "" {
			action = *s.Action
		}
		if s.Hours != nil {
			hours = *s.Hours
		}
	}
	return action, time.Duration(hours) * time.Hour
}

// search reads the log of the filter from now on and looks for suspicious
// questions, until ctx ends.
func (m *Manager) search(ctx context.Context) {
	d, from := newDetector(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(readEvery):
		}
		f := m.settings()
		if action, _ := suspicion(f); action == api.DnsSuspiciousActionOff {
			d, from = newDetector(), time.Now()
			m.restop(ctx)
			continue
		}
		now := time.Now()
		list, err := m.questions(ctx, from.Add(-late))
		if err != nil {
			slog.Debug("the log of the DNS filter cannot be read", "error", err)
		} else {
			from = now
			if m.forgot.Swap(false) {
				clear(d.flows) // or its next question would count again
			}
			m.suspect(d.look(list, m.fine(f)))
		}
		m.restop(ctx)
	}
}

// fine are the domains whose questions are never suspicious.
func (m *Manager) fine(f *api.DnsFilter) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]string{"internal", "local"}, m.inside...)
	if f.Suspicious != nil {
		for _, d := range model.List(f.Suspicious.Ignore) {
			out = append(out, domain(d))
		}
	}
	return out
}

// questions reads what was asked since from.
func (m *Manager) questions(ctx context.Context, from time.Time) ([]asked, error) {
	var out []asked
	v := url.Values{"from": {from.UTC().Format(time.RFC3339Nano)}, "limit": {"1000"}}
	for range maxPages {
		var page struct {
			Records []asked `json:"records"`
			Next    string  `json:"next_cursor"`
		}
		if err := m.call(ctx, http.MethodGet, "/query-log?"+v.Encode(), nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Records...)
		if page.Next == "" {
			return out, nil
		}
		v.Set("cursor", page.Next)
	}
	slog.Warn("devices ask more than can be searched for suspicious questions")
	return out, nil
}

// suspect remembers what was found, tells about it, and stops the domain if
// the settings say so.
func (m *Manager) suspect(found []api.DnsFind) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config == nil {
		return // it was just turned off
	}
	action, stop := suspicion(m.config)
	for _, n := range found {
		i := slices.IndexFunc(m.finds, func(o *api.DnsFind) bool {
			return o.Kind == n.Kind && o.Device == n.Device && model.Str(o.Domain) == model.Str(n.Domain)
		})
		if i < 0 {
			m.finds = append(m.finds, &n)
			i = len(m.finds) - 1
		}
		f := m.finds[i]
		f.Last, f.Names, f.Samples = n.Last, max(f.Names, n.Names), n.Samples
		what := fmt.Sprintf("Asks for many random names that do not exist, such as %s. Malware does this to find its master. Check this device", n.Samples[0])
		if d := model.Str(f.Domain); d != "" {
			what = fmt.Sprintf("Asks for many different names below %s, as programs do that hide data in DNS. Check this device", d)
			if action == api.DnsSuspiciousActionBlock {
				until := time.Now().Add(stop)
				f.StoppedUntil = &until
				what = fmt.Sprintf("Asked for many different names below %s, as programs do that hide data in DNS. The domain is stopped for everybody. Check this device", d)
			}
		}
		if a, err := netip.ParseAddr(f.Device); err == nil {
			m.Report(a, what)
		}
		m.changed = true
	}
}

// restop forgets what is old, and tells dnsmasq which domains it does not ask
// anybody about. It does nothing if nothing changed.
func (m *Manager) restop(ctx context.Context) {
	var fine []string
	if f := m.settings(); f != nil {
		fine = m.fine(f)
	}
	m.mu.Lock()
	if m.base != nil && m.override() {
		m.poke()
	}
	action, _ := suspicion(m.config)
	now := time.Now()
	allowed := m.allowed
	fine = append(fine, allowed...)
	m.finds = slices.DeleteFunc(m.finds, func(f *api.DnsFind) bool {
		old := now.Sub(f.Last) > keepFinds
		m.changed = m.changed || old
		return old
	})
	if n := len(m.finds) - maxFinds; n > 0 {
		slices.SortStableFunc(m.finds, func(a, b *api.DnsFind) int { return a.Last.Compare(b.Last) })
		m.finds, m.changed = m.finds[n:], true
	}
	stopped := slices.DeleteFunc(slices.Clone(m.blocked), func(d string) bool { return slices.Contains(allowed, d) })
	for _, f := range m.finds {
		if f.StoppedUntil == nil {
			continue
		}
		if action != api.DnsSuspiciousActionBlock || now.After(*f.StoppedUntil) || slices.ContainsFunc(fine, func(d string) bool { return within(*f.Domain, d) }) {
			f.StoppedUntil, m.changed = nil, true
			continue
		}
		stopped = append(stopped, *f.Domain)
	}
	slices.Sort(stopped)
	stopped = slices.Compact(stopped)
	if !slices.Equal(stopped, m.stopped) {
		m.stopped = stopped
		m.reown()
		m.poke()
	}
	if m.changed {
		if err := store.WriteJSON(m.path("finds.json"), m.finds); err != nil {
			slog.Error("cannot keep the suspicious questions", "error", err)
		} else {
			m.changed = false
		}
	}
	m.mu.Unlock()

	text := stopLines(stopped, allowed)
	file := m.path(render.DnsStoppedName)
	if have, err := os.ReadFile(file); err == nil && string(have) == text || errors.Is(err, fs.ErrNotExist) && text == "" {
		return
	}
	if err := store.Write(file, []byte(text), 0o644); err != nil {
		slog.Error("suspicious domains cannot be stopped", "error", err)
		return
	}
	if err := m.Reread(ctx); err != nil {
		slog.Error("the DNS server does not know which domains are stopped", "error", err)
		_ = os.Remove(file) // to try again
	}
}

// Finds are the suspicious questions of the last month, newest first.
func (m *Manager) Finds() []api.DnsFind {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]api.DnsFind, 0, len(m.finds))
	for _, f := range m.finds {
		out = append(out, *f)
	}
	slices.SortStableFunc(out, func(a, b api.DnsFind) int { return b.Last.Compare(a.Last) })
	return out
}

// Forget drops what was found about a device and a domain, which may be empty.
// A domain that was stopped is answered again. It reports whether there was
// anything.
func (m *Manager) Forget(ctx context.Context, device, domain string) bool {
	m.mu.Lock()
	n := len(m.finds)
	m.finds = slices.DeleteFunc(m.finds, func(f *api.DnsFind) bool { return f.Device == device && model.Str(f.Domain) == domain })
	gone := len(m.finds) < n
	m.changed = m.changed || gone
	m.mu.Unlock()
	if gone {
		m.forgot.Store(true)
		m.restop(ctx)
	}
	return gone
}

// load reads what was found before the last start.
func (m *Manager) load() {
	if err := store.ReadJSON(m.path("finds.json"), &m.finds); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("the earlier suspicious questions are unreadable", "error", err)
		m.finds = nil
	}
}
