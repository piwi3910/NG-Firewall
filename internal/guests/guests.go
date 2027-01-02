// Package guests lets the devices of guests through once somebody signed in or
// accepted the terms on a page of the firewall.
package guests

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	tick = 5 * time.Second
	// Rules are loaded a moment after they were written, so the list of devices
	// is sent again for so long.
	settle = 30 * time.Second
)

// Neighbour is a device on a connected network.
type Neighbour struct {
	Addr      netip.Addr
	Interface string
	MAC       string
}

// Manager keeps the list of devices that signed in, and serves the page.
type Manager struct {
	// What it needs from the rest of the firewall.
	Nft         func(ctx context.Context, script string) error
	Cut         func(ctx context.Context, match func(netip.Addr) bool) error
	Neighbours  func(ctx context.Context) ([]Neighbour, error)
	Check       func(addr, name, password, code string) (auth.Login, error)
	Certificate func(name string) *tls.Certificate
	Known       func([]identity.Entry)
	Log         func(name, text string)

	file    string
	images  string     // the directory with images for the page
	storing sync.Mutex // one image at a time
	wake    chan struct{}

	mu     sync.Mutex
	c      model.Config
	state  State
	seen   map[string][]netip.Addr // addresses of devices, by hardware address
	again  time.Time               // send the list again until then
	wrong  map[string]*failures
	faults [2]string // of the page without and with TLS

	// apply is held while the list goes to the kernel, so that an older one
	// cannot come last.
	apply sync.Mutex
	let   map[string]time.Time // what the kernel lets through
}

type failures struct {
	count int
	until time.Time
}

// New loads who signed in from dir.
func New(dir string) *Manager {
	m := &Manager{
		file: filepath.Join(dir, "guests.json"), images: filepath.Join(dir, "guest-images"), wake: make(chan struct{}, 1),
		state: newState(), seen: map[string][]netip.Addr{}, wrong: map[string]*failures{}, let: map[string]time.Time{},
	}
	s := newState()
	if err := store.ReadJSON(m.file, &s); err == nil {
		if s.Devices != nil && s.Vouchers != nil {
			m.state = s
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		slog.Error("guests have to sign in again", "error", err)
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

// Placed is part of engine.Placer. New rules begin with the devices that signed
// in before.
func (m *Manager) Placed(c model.Config, r *render.Rendered) {
	if len(model.GuestInterfaces(c)) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.again = time.Now().Add(settle)
	*r.Guests = list(m.active(c, time.Now()))
}

func list(in map[string]time.Time) []render.SignedIn {
	out := []render.SignedIn{}
	for _, mac := range slices.Sorted(maps.Keys(in)) {
		out = append(out, render.SignedIn{MAC: mac, Until: in[mac]})
	}
	return out
}

// active returns the devices that c lets through now. It needs m.mu.
func (m *Manager) active(c model.Config, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	if len(model.GuestInterfaces(c)) == 0 {
		return out
	}
	g, _ := model.Guests(c)
	for mac, d := range m.state.Devices {
		if !now.Before(d.Until) || !slices.Contains(model.List(g.Methods), d.Method) {
			continue
		}
		if d.Method == api.GuestAccessMethodsUser && !identity.Matches(c, model.List(g.Users), d.User, d.Groups) {
			continue
		}
		if d.Method == api.GuestAccessMethodsVoucher && m.state.Vouchers[d.Voucher].Deleted {
			continue
		}
		out[mac] = d.Until
	}
	return out
}

// refresh brings the kernel up to date, and ends the connections of devices
// that are out.
func (m *Manager) refresh(ctx context.Context) error {
	m.apply.Lock()
	defer m.apply.Unlock()
	m.mu.Lock()
	on := len(model.GuestInterfaces(m.c)) > 0
	now := m.active(m.c, time.Now())
	again := time.Now().Before(m.again)
	m.mu.Unlock()
	if !on {
		if len(m.let) > 0 {
			m.Known(nil)
			clear(m.let)
		}
		return nil
	}
	m.look(ctx, now)
	if again || !maps.Equal(now, m.let) {
		if err := m.Nft(ctx, render.GuestUpdate(list(now))); err != nil {
			return err
		}
	}
	var out []netip.Addr
	m.mu.Lock()
	for mac := range m.let {
		if _, ok := now[mac]; !ok {
			out = append(out, m.seen[mac]...)
			delete(m.seen, mac)
		}
	}
	var known []identity.Entry
	for mac := range now {
		if d := m.state.Devices[mac]; d.Method == api.GuestAccessMethodsUser {
			for _, a := range m.seen[mac] {
				known = append(known, identity.Entry{Addr: a, User: d.User, Groups: d.Groups})
			}
		}
	}
	m.mu.Unlock()
	m.let = now
	if len(out) > 0 {
		// The fast path does not look at the list.
		if err := m.Cut(ctx, func(a netip.Addr) bool { return slices.Contains(out, a) }); err != nil {
			slog.Error("connections of a guest whose time is over may go on", "error", err)
		}
	}
	m.Known(known)
	return nil
}

// look finds the addresses of the devices in now. One that is silent keeps the
// addresses it had, until another device has them.
func (m *Manager) look(ctx context.Context, now map[string]time.Time) {
	if len(now) == 0 && len(m.let) == 0 {
		return
	}
	ns, err := m.Neighbours(ctx)
	if err != nil {
		slog.Warn("cannot look for guests", "error", err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ports := model.GuestInterfaces(m.c)
	owner := map[netip.Addr]string{}
	for _, n := range ns {
		if slices.Contains(ports, n.Interface) && !n.Addr.IsLinkLocalUnicast() {
			owner[n.Addr] = n.MAC
		}
	}
	for mac, as := range m.seen {
		m.seen[mac] = slices.DeleteFunc(as, func(a netip.Addr) bool { o, ok := owner[a]; return ok && o != mac })
	}
	for a, mac := range owner {
		_, was := m.let[mac]
		if _, is := now[mac]; (is || was) && !slices.Contains(m.seen[mac], a) {
			m.seen[mac] = append(m.seen[mac], a)
			slices.SortFunc(m.seen[mac], netip.Addr.Compare)
		}
	}
}

// Run serves the page while guest access is on, and ends what is over.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	plain, secure := &page{m: m, at: 0}, &page{m: m, at: 1}
	defer plain.stop()
	defer secure.stop()
	for {
		m.mu.Lock()
		on, name := len(model.GuestInterfaces(m.c)) > 0, model.GuestName(m.c)
		for mac, f := range m.wrong {
			if time.Now().After(f.until) {
				delete(m.wrong, mac)
			}
		}
		m.mu.Unlock()
		plain.keep(ctx, on)
		secure.keep(ctx, on && name != "")
		if err := m.refresh(ctx); err != nil {
			slog.Error("guests cannot be let through", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-t.C:
		}
	}
}

// ---- signing in ----

const maxWrong = 20

var errWait = errors.New("too many wrong codes. Try again in a few minutes")

// attempt is what a guest sent.
type attempt struct {
	method                        api.GuestAccessMethods
	voucher, user, password, code string
}

// enter lets the device with mac through, if the attempt is good.
func (m *Manager) enter(ctx context.Context, addr netip.Addr, mac string, a attempt) error {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	g, _ := model.Guests(c)
	if !slices.Contains(model.List(g.Methods), a.method) {
		return errors.New("this way to connect is not available. Load the page again")
	}
	now := time.Now().UTC()
	d := Device{MAC: mac, Method: a.method, Since: now, Until: now.Add(time.Duration(*g.Hours) * time.Hour), Changed: now}
	how := "accepted the terms"
	if a.method == api.GuestAccessMethodsUser {
		l, err := m.Check(addr.String(), a.user, a.password, a.code)
		if err != nil {
			return err
		}
		if !identity.Matches(c, model.List(g.Users), l.User, l.Groups) {
			return errors.New("this account may not use the guest network")
		}
		d.User, d.Groups, how = l.User, l.Groups, "signed in as "+l.User
	}
	if err := func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if _, again := m.state.Devices[mac]; !again && len(m.state.Devices) >= maxDevices {
			m.state.purge(now)
			maps.DeleteFunc(m.state.Devices, func(_ string, d Device) bool { return !now.Before(d.Until) })
			if len(m.state.Devices) >= maxDevices {
				return errors.New("too many devices are connected. Try again later")
			}
		}
		if a.method == api.GuestAccessMethodsVoucher {
			f := m.wrong[mac]
			if f != nil && f.count >= maxWrong && now.Before(f.until) {
				return errWait
			}
			v, err := m.redeem(a.voucher, mac, now)
			if err != nil {
				if f == nil {
					f = &failures{}
					m.wrong[mac] = f
				}
				f.count++
				f.until = now.Add(10 * time.Minute)
				return err
			}
			d.Voucher, d.Until, how = v.Code, v.end(), "used the voucher ending in "+last(v.Code)
		}
		m.state.Devices[mac] = d
		m.save()
		return nil
	}(); err != nil {
		return err
	}
	if err := m.refresh(ctx); err != nil {
		slog.Error("a guest cannot be let through", "error", err)
		return errors.New("the firewall could not let this device through. Try again in a moment")
	}
	m.Log(mac, "The guest device "+mac+" at "+addr.String()+" "+how)
	return nil
}

// End signs a device out.
func (m *Manager) End(ctx context.Context, mac string) error {
	m.mu.Lock()
	d, ok := m.state.Devices[mac]
	now := time.Now().UTC()
	if ok = ok && now.Before(d.Until); ok {
		d.Until, d.Changed = now, now
		m.state.Devices[mac] = d
		m.save()
	}
	m.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	return m.refresh(ctx)
}

// Status describes the page and the devices that are signed in.
func (m *Manager) Status() api.GuestStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := api.GuestStatus{Enabled: len(model.GuestInterfaces(m.c)) > 0, Devices: []api.GuestDevice{}}
	if !out.Enabled {
		return out
	}
	fault := cmp.Or(m.faults[0], m.faults[1])
	if name := model.GuestName(m.c); name != "" {
		if m.ready(m.c) {
			out.Address = model.Ptr(render.GuestURL(m.c))
		} else if fault == "" {
			fault = "The certificate is not ready yet. Until then the page has no encryption, and nobody can sign in with a password"
		}
	}
	if fault != "" {
		out.Error = &fault
	}
	for mac := range m.active(m.c, time.Now()) {
		d := m.state.Devices[mac]
		x := api.GuestDevice{Mac: mac, Method: api.GuestDeviceMethod(d.Method), Since: d.Since, Until: d.Until, Addresses: []string{}}
		for _, a := range m.seen[mac] {
			x.Addresses = append(x.Addresses, a.String())
		}
		if d.User != "" {
			x.User = &d.User
		}
		if d.Voucher != "" {
			x.Voucher = model.Ptr(last(d.Voucher))
			if t := m.state.Vouchers[d.Voucher].Description; t != "" {
				x.Description = &t
			}
		}
		out.Devices = append(out.Devices, x)
	}
	slices.SortFunc(out.Devices, func(a, b api.GuestDevice) int {
		return cmp.Or(b.Since.Compare(a.Since), strings.Compare(a.Mac, b.Mac))
	})
	return out
}

// Waiting reports whether c makes a device sign in that has not done so.
func (m *Manager) Waiting(c model.Config, mac string, addr netip.Addr) bool {
	for _, d := range model.GuestExempt(c) {
		if slices.Contains(model.List(d.Addresses), addr.String()) || mac != "" && slices.ContainsFunc(model.List(d.Macs), func(x string) bool { return strings.EqualFold(x, mac) }) {
			return false
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, in := m.active(c, time.Now())[mac]
	return !in
}
