package ddns

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ddns/services"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// login is what a service needs to know who asks.
type login struct {
	username, password, record, server, address, algorithm string
	settings                                               map[string]string // of a DNS account
	secrets                                                []string          // what no error may show
}

// signIn returns the login of d, from its DNS account if it uses one.
func signIn(s services.Service, d api.DynamicDns, accounts []api.DnsAccount) (login, error) {
	l := login{username: model.Str(d.Username), password: model.Str(d.Password), record: model.Str(d.Record), server: model.Str(d.Server), address: model.Str(d.Url)}
	l.secrets = []string{l.password}
	n := model.Str(d.Account)
	if n == "" {
		return l, nil
	}
	a, ok := model.DNSAccountNamed(accounts, n)
	if !ok {
		return l, fmt.Errorf("there is no DNS account named %s", n)
	}
	l.settings = map[string]string{}
	for _, x := range model.Items(a.Settings) {
		l.settings[x.Name] = strings.TrimSpace(cmp.Or(model.Str(x.Value), model.Str(x.Secret)))
		l.secrets = append(l.secrets, strings.TrimSpace(model.Str(x.Secret)))
	}
	l.password = strings.TrimSpace(model.Str(a.Token))
	if s.AccountPassword != "" {
		l.password = l.settings[s.AccountPassword]
	}
	l.secrets = append(l.secrets, l.password)
	l.username, l.address = l.settings[s.AccountUsername], l.settings[s.AccountAddress]
	if s.Account == "rfc2136" {
		l.username, l.server = model.Str(a.KeyName), model.Str(a.Server)
		if a.KeyAlgorithm != nil {
			l.algorithm = string(*a.KeyAlgorithm)
		}
	}
	return l, nil
}

// fqdn is the name as most services write it.
func fqdn(d api.DynamicDns) string { return strings.ToLower(strings.TrimSuffix(d.Hostname, ".")) }

// below returns the part of a name before its zone, empty for the zone itself.
func below(name, zone string) string { return strings.TrimSuffix(strings.TrimSuffix(name, zone), ".") }

func typeOf(ip netip.Addr) string {
	if ip.Is4() {
		return "A"
	}
	return "AAAA"
}

// fields returns the values for the placeholders of an address. What is missing has no entry.
func fields(s services.Service, d api.DynamicDns, l login, ips []netip.Addr, one netip.Addr) map[string]string {
	name := fqdn(d)
	zone, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		zone = name
	}
	out := map[string]string{
		"hostname": name, "username": l.username, "password": l.password, "record": l.record, "server": l.server,
		"short": strings.TrimSuffix(name, "."+s.Suffix), "zone": zone, "sub": cmp.Or(below(name, zone), "@"), "root": fmt.Sprint(name == zone),
		"addr": one.String(), "type": typeOf(one),
	}
	if x := below(name, zone); x != "" {
		out["leaf"] = x
	}
	var all []string
	for _, ip := range ips {
		all = append(all, ip.String())
		if ip.Is4() {
			out["ip"] = ip.String()
		} else {
			out["ip6"] = ip.String()
		}
	}
	out["ips"] = strings.Join(all, ",")
	return out
}

// fill puts the values in s. It reports whether one without a default is missing.
func fill(s string, values map[string]string, quote func(string) string) (string, bool) {
	var b strings.Builder
	complete := true
	for {
		before, rest, found := strings.Cut(s, "{")
		b.WriteString(before)
		if !found {
			return b.String(), complete
		}
		var field string
		field, s, _ = strings.Cut(rest, "}")
		field, other, hasOther := strings.Cut(field, "|")
		v, ok := values[field]
		if !ok {
			v, ok = other, hasOther
		}
		complete = complete && ok
		b.WriteString(quote(v))
	}
}

func plain(s string) string { return s }

// address returns the address of an update, without the parameters that have no value.
func address(template string, values map[string]string) string {
	base, query, _ := strings.Cut(template, "?")
	base, _ = fill(base, values, func(s string) string {
		if s == values["server"] {
			return s // it can have a port
		}
		return url.PathEscape(s)
	})
	var params []string
	for p := range strings.SplitSeq(query, "&") {
		if v, ok := fill(p, values, url.QueryEscape); ok && v != "" {
			params = append(params, v)
		}
	}
	if len(params) == 0 {
		return base
	}
	return base + "?" + strings.Join(params, "&")
}

// viaAddress updates a name at a service that only needs an address to be called.
func (u *Updater) viaAddress(ctx context.Context, s services.Service, d api.DynamicDns, l login, ips []netip.Addr) error {
	calls := ips[:1]
	if strings.Contains(s.Update+s.Header, "{addr}") {
		calls = ips
	}
	for _, one := range calls {
		v := fields(s, d, l, ips, one)
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, address(s.Update, v), nil)
		if err != nil {
			return errors.New("the server name is not valid")
		}
		if s.Basic != "" {
			user, password, _ := strings.Cut(s.Basic, ":")
			user, _ = fill(user, v, plain)
			password, _ = fill(password, v, plain)
			r.SetBasicAuth(user, password)
		}
		if s.Header != "" {
			h, _ := fill(s.Header, v, plain)
			k, x, _ := strings.Cut(h, ": ")
			r.Header.Set(k, x)
		}
		code, b, err := u.send(r)
		if err != nil {
			return err
		}
		if err := verdict(s, v, code, b); err != nil {
			return err
		}
	}
	return nil
}

// verdict tells from an answer whether the update worked.
func verdict(s services.Service, values map[string]string, code int, b []byte) error {
	text := line(b)
	low := strings.ToLower(text)
	word, _, _ := strings.Cut(low, " ")
	switch word = strings.TrimRight(word, ".,:"); word {
	case "good", "nochg":
		if s.Words && code/100 == 2 {
			return nil
		}
	case "badauth":
		return errors.New("the service refused the user name or password")
	case "nohost", "notfqdn", "!yours":
		return errors.New("the service does not know this name")
	case "abuse":
		return errors.New("the service blocked this name after too many updates")
	}
	if code == http.StatusUnauthorized {
		return errors.New("the service refused the user name or password")
	}
	if code/100 == 2 {
		if len(s.Good) == 0 && !s.Words && word != "ko" {
			return nil
		}
		for _, g := range s.Good {
			if g, _ = fill(g, values, plain); strings.Contains(strings.ToLower(string(b)), g) {
				return nil
			}
		}
		// Some services answer with an object that holds the word.
		var o map[string]any
		if s.Words && json.Unmarshal(b, &o) == nil {
			for _, x := range o {
				if t, _ := x.(string); strings.HasPrefix(t, "good") || strings.HasPrefix(t, "nochg") || t == "success" {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("the service answered %d %s", code, text)
}

// hide leaves secrets out of an answer that repeats them.
func hide(s string, secrets []string) string {
	for _, x := range secrets {
		if x != "" {
			s = strings.NewReplacer(x, "…", url.QueryEscape(x), "…").Replace(s)
		}
	}
	return s
}
