// Package ddns keeps names on the internet pointed at this firewall.
package ddns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ddns/services"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	userAgent = "Kuvryn-Guard/1.0"
	// Services block clients that repeat a failing update too often.
	firstRetry = time.Minute
	lastRetry  = 2 * time.Hour
	// Services forget names that are never updated.
	refresh = 25 * 24 * time.Hour
)

var shared = netip.MustParsePrefix("100.64.0.0/10")

type record struct {
	Settings  string       `json:"settings"` // hash of what was used
	Addresses []netip.Addr `json:"addresses"`
	Updated   time.Time    `json:"updated"`

	failure string
	retry   time.Time
	wait    time.Duration
}

// Updater publishes addresses.
type Updater struct {
	path      string
	client    *http.Client
	addresses func(name string) ([]netip.Addr, error)

	mu      sync.Mutex
	records map[string]*record
	busy    bool
}

// New creates an updater that remembers in path what it published.
func New(path string) *Updater {
	u := &Updater{
		path: path, addresses: Addresses,
		client:  &http.Client{Timeout: 30 * time.Second},
		records: map[string]*record{},
	}
	_ = store.ReadJSON(path, &u.records) // missing on the first start
	return u
}

// Addresses returns the addresses that an interface has now.
func Addresses(name string) ([]netip.Addr, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("%s is not connected", name)
	}
	as, err := i.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// Public reports whether the internet can reach a.
func Public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a)
}

// pick returns the public addresses to publish, IPv4 first.
func pick(d api.DynamicDns, all []netip.Addr) ([]netip.Addr, error) {
	if host, ok := model.HostPart(model.Str(d.HostPart)); ok {
		for _, a := range all {
			if Public(a) && a.Is6() {
				return []netip.Addr{model.WithHostPart(netip.PrefixFrom(a, 64), host)}, nil
			}
		}
		return nil, fmt.Errorf("%s has no public IPv6 network", d.Interface)
	}
	var out []netip.Addr
	for _, v4 := range []bool{true, false} {
		if !v4 && !model.Bool(d.Ipv6) {
			continue
		}
		if i := slices.IndexFunc(all, func(a netip.Addr) bool { return Public(a) && a.Is4() == v4 }); i >= 0 {
			out = append(out, all[i])
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no public address", d.Interface)
	}
	return out, nil
}

// Follow publishes what changed, in the background.
func (u *Updater) Follow(ctx context.Context, c model.Config) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.busy {
		return
	}
	known := map[string]bool{}
	var due []api.DynamicDns
	accounts := model.List(c.DnsAccounts)
	for _, d := range model.List(c.DynamicDns) {
		if model.Bool(d.Disabled) {
			continue
		}
		known[d.Hostname] = true
		if u.due(d, accounts) {
			due = append(due, d)
		}
	}
	for n := range u.records {
		if !known[n] {
			delete(u.records, n)
			u.save()
		}
	}
	if len(due) == 0 {
		return
	}
	u.busy = true
	go func() {
		for _, d := range due {
			u.update(ctx, d, accounts)
		}
		u.mu.Lock()
		u.busy = false
		u.mu.Unlock()
	}()
}

// settings returns a hash of all that an update depends on.
func settings(d api.DynamicDns, accounts []api.DnsAccount) string {
	d.Password = model.Ptr(hash(model.Str(d.Password)))
	d.Uuid = nil
	b, _ := json.Marshal(d)
	if a, ok := model.DNSAccountNamed(accounts, model.Str(d.Account)); ok {
		a.Uuid, a.Description = nil, nil
		x, _ := json.Marshal(a)
		b = append(b, x...)
	}
	return hash(string(b))
}

func (u *Updater) due(d api.DynamicDns, accounts []api.DnsAccount) bool {
	r := u.records[d.Hostname]
	if r == nil || r.Settings != settings(d, accounts) {
		u.records[d.Hostname] = &record{Settings: settings(d, accounts)}
		return true
	}
	if r.failure != "" {
		return time.Now().After(r.retry)
	}
	all, err := u.addresses(d.Interface)
	if err != nil {
		return false // published again once it is connected
	}
	now, err := pick(d, all)
	return err != nil || !slices.Equal(now, r.Addresses) || time.Since(r.Updated) > refresh
}

func (u *Updater) update(ctx context.Context, d api.DynamicDns, accounts []api.DnsAccount) {
	all, err := u.addresses(d.Interface)
	var ips []netip.Addr
	if err == nil {
		ips, err = pick(d, all)
	}
	local := err != nil
	if err == nil {
		err = u.publish(ctx, d, accounts, ips)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	r := u.records[d.Hostname]
	if r == nil || r.Settings != settings(d, accounts) {
		return // changed meanwhile
	}
	if err != nil {
		if r.failure != err.Error() {
			// The status tells why. It can have words of the service, which stay out of the log.
			slog.Warn("dynamic DNS update failed, its status tells why", "name", d.Hostname)
		}
		r.failure = err.Error()
		r.wait = min(max(r.wait*2, firstRetry), lastRetry)
		if local {
			r.wait = 5 * time.Second // nobody was asked
		}
		r.retry = time.Now().Add(r.wait)
		return
	}
	*r = record{Settings: r.Settings, Addresses: ips, Updated: time.Now()}
	slog.Info("dynamic DNS updated", "name", d.Hostname, "addresses", ips)
	u.save()
}

func (u *Updater) save() {
	if err := store.WriteJSON(u.path, u.records); err != nil {
		slog.Warn("cannot remember dynamic DNS", "error", err)
	}
}

// Status tells about every name of c.
func (u *Updater) Status(c model.Config) []api.DynamicDnsStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := []api.DynamicDnsStatus{}
	for _, d := range model.List(c.DynamicDns) {
		s := api.DynamicDnsStatus{Hostname: d.Hostname, Addresses: []string{}}
		if r := u.records[d.Hostname]; r != nil && !model.Bool(d.Disabled) {
			for _, a := range r.Addresses {
				s.Addresses = append(s.Addresses, a.String())
			}
			if !r.Updated.IsZero() {
				s.Updated = &r.Updated
			}
			if r.failure != "" {
				s.Error = &r.failure
			}
		}
		out = append(out, s)
	}
	return out
}

func (u *Updater) publish(ctx context.Context, d api.DynamicDns, accounts []api.DnsAccount, ips []netip.Addr) error {
	s, ok := services.Find(d.Provider)
	if !ok {
		return fmt.Errorf("this version does not know the service %s", d.Provider)
	}
	l, err := signIn(s, d, accounts)
	if err != nil {
		return err
	}
	switch {
	case s.Code == services.URL:
		err = u.viaURL(ctx, d, ips)
	case s.Update != "":
		err = u.viaAddress(ctx, s, d, l, ips)
	default:
		err = u.viaHost(ctx, s, d, l, ips)
	}
	if err != nil {
		return errors.New(cut(hide(err.Error(), l.secrets)))
	}
	return nil
}

// send makes a request. Errors never show its address, which can hold a
// password.
func (u *Updater) send(r *http.Request) (int, []byte, error) {
	r.Header.Set("User-Agent", userAgent)
	resp, err := u.client.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, err
}

// line returns an answer as one line.
func line(b []byte) string {
	return strings.Join(strings.Fields(strings.ToValidUTF8(string(b), "")), " ")
}

// cut shortens an error. It comes after hide, as half a password would stay.
func cut(s string) string {
	if len(s) > 250 {
		s = strings.ToValidUTF8(s[:250], "")
	}
	return s
}

func (u *Updater) viaURL(ctx context.Context, d api.DynamicDns, ips []netip.Addr) error {
	fill := map[string]string{"{hostname}": d.Hostname, "{username}": model.Str(d.Username), "{password}": model.Str(d.Password), "{ip}": "", "{ip6}": ""}
	for _, ip := range ips {
		if ip.Is4() {
			fill["{ip}"] = ip.String()
		} else {
			fill["{ip6}"] = ip.String()
		}
	}
	var pairs []string
	for k, v := range fill {
		pairs = append(pairs, k, url.QueryEscape(v))
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.NewReplacer(pairs...).Replace(model.Str(d.Url)), nil)
	if err != nil {
		return errors.New("the address to call is not valid")
	}
	code, b, err := u.send(r)
	if err != nil {
		return err
	}
	// DuckDNS answers KO with the code for success.
	if code/100 != 2 || line(b) == "KO" {
		return fmt.Errorf("the service answered %d %s", code, line(b))
	}
	return nil
}

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:12])
}
