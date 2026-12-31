// Package ddns keeps names on the internet pointed at this firewall.
package ddns

import (
	"bytes"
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

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/store"
)

const (
	userAgent = "NG-Firewall/1.0"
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
	path       string
	cloudflare string
	client     *http.Client
	addresses  func(name string) ([]netip.Addr, error)

	mu      sync.Mutex
	records map[string]*record
	busy    bool
}

// New creates an updater that remembers in path what it published.
func New(path string) *Updater {
	u := &Updater{
		path: path, cloudflare: "https://api.cloudflare.com/client/v4", addresses: Addresses,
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
	for _, d := range model.List(c.DynamicDns) {
		if model.Bool(d.Disabled) {
			continue
		}
		known[d.Hostname] = true
		if u.due(d) {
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
			u.update(ctx, d)
		}
		u.mu.Lock()
		u.busy = false
		u.mu.Unlock()
	}()
}

func settings(d api.DynamicDns) string {
	d.Password = model.Ptr(hash(model.Str(d.Password)))
	b, _ := json.Marshal(d)
	return hash(string(b))
}

func (u *Updater) due(d api.DynamicDns) bool {
	r := u.records[d.Hostname]
	if r == nil || r.Settings != settings(d) {
		u.records[d.Hostname] = &record{Settings: settings(d)}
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

func (u *Updater) update(ctx context.Context, d api.DynamicDns) {
	all, err := u.addresses(d.Interface)
	var ips []netip.Addr
	if err == nil {
		ips, err = pick(d, all)
	}
	local := err != nil
	if err == nil {
		err = u.publish(ctx, d, ips)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	r := u.records[d.Hostname]
	if r == nil || r.Settings != settings(d) {
		return // changed meanwhile
	}
	if err != nil {
		if r.failure != err.Error() {
			slog.Warn("dynamic DNS update failed", "name", d.Hostname, "error", err)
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

func (u *Updater) publish(ctx context.Context, d api.DynamicDns, ips []netip.Addr) error {
	switch d.Provider {
	case api.DynamicDnsProviderCloudflare:
		for _, ip := range ips {
			if err := u.viaCloudflare(ctx, d, ip); err != nil {
				return err
			}
		}
		return nil
	case api.DynamicDnsProviderDyndns2:
		return u.viaDyndns(ctx, d, ips)
	}
	return u.viaURL(ctx, d, ips)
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

func short(b []byte) string {
	s := strings.Join(strings.Fields(strings.ToValidUTF8(string(b), "")), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func (u *Updater) viaDyndns(ctx context.Context, d api.DynamicDns, ips []netip.Addr) error {
	var words []string
	for _, ip := range ips {
		words = append(words, ip.String())
	}
	q := url.Values{"hostname": {d.Hostname}, "myip": {strings.Join(words, ",")}}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+model.Str(d.Server)+"/nic/update?"+q.Encode(), nil)
	if err != nil {
		return errors.New("the server name is not valid")
	}
	r.SetBasicAuth(model.Str(d.Username), model.Str(d.Password))
	code, b, err := u.send(r)
	if err != nil {
		return err
	}
	answer, _, _ := strings.Cut(short(b), " ")
	switch answer {
	case "good", "nochg":
		return nil
	case "badauth":
		return errors.New("the service refused the user name or password")
	case "nohost", "notfqdn":
		return errors.New("the service does not know this name")
	case "abuse":
		return errors.New("the service blocked this name after too many updates")
	}
	return fmt.Errorf("the service answered %d %s", code, short(b))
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
	if code/100 != 2 || short(b) == "KO" {
		return fmt.Errorf("the service answered %d %s", code, short(b))
	}
	return nil
}

func (u *Updater) cloudflareCall(ctx context.Context, d api.DynamicDns, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, u.cloudflare+path, rd)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+model.Str(d.Password))
	r.Header.Set("Content-Type", "application/json")
	code, b, err := u.send(r)
	if err != nil {
		return err
	}
	var a struct {
		Success bool
		Errors  []struct{ Message string }
		Result  json.RawMessage
	}
	if json.Unmarshal(b, &a) != nil {
		return fmt.Errorf("Cloudflare answered %d", code)
	}
	if !a.Success {
		if len(a.Errors) > 0 {
			return fmt.Errorf("Cloudflare: %s", a.Errors[0].Message)
		}
		return fmt.Errorf("Cloudflare answered %d", code)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(a.Result, out)
}

func (u *Updater) viaCloudflare(ctx context.Context, d api.DynamicDns, ip netip.Addr) error {
	name := strings.ToLower(strings.TrimSuffix(d.Hostname, "."))
	type item struct{ ID, Content string }
	var zone string
	// The zone is the name itself or a domain above it.
	for rest := name; strings.Contains(rest, ".") && zone == ""; _, rest, _ = strings.Cut(rest, ".") {
		var zs []item
		if err := u.cloudflareCall(ctx, d, http.MethodGet, "/zones?name="+url.QueryEscape(rest), nil, &zs); err != nil {
			return err
		}
		if len(zs) > 0 {
			zone = zs[0].ID
		}
	}
	if zone == "" {
		return errors.New("the API token cannot see the zone of this name")
	}
	typ := "A"
	if ip.Is6() {
		typ = "AAAA"
	}
	base := "/zones/" + url.PathEscape(zone) + "/dns_records"
	var rs []item
	if err := u.cloudflareCall(ctx, d, http.MethodGet, base+"?type="+typ+"&name="+url.QueryEscape(name), nil, &rs); err != nil {
		return err
	}
	if len(rs) == 0 {
		return u.cloudflareCall(ctx, d, http.MethodPost, base, map[string]any{"type": typ, "name": name, "content": ip.String(), "ttl": 60, "proxied": false}, nil)
	}
	if rs[0].Content == ip.String() {
		return nil
	}
	return u.cloudflareCall(ctx, d, http.MethodPatch, base+"/"+url.PathEscape(rs[0].ID), map[string]any{"content": ip.String()}, nil)
}

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:12])
}
