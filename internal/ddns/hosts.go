package ddns

import (
	"bytes"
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

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ddns/services"
)

// change is one record that should exist: an address of a name.
type change struct {
	name string // the whole name
	zone string // the domain it is in
	sub  string // what is before the domain, empty for the domain itself
	typ  string // A or AAAA
	ip   string
}

// at is the name in the domain for services that write @ for the domain itself.
func (c change) at() string { return cmp.Or(c.sub, "@") }

// host changes records at a company. It wraps what it cannot find in the domain
// with elsewhere, and is then asked again with the domain above.
type host func(*caller, change) error

var hosts = map[string]host{
	"alibaba": alibaba, "azure": azure, "bunny": bunny, services.Cloudflare: cloudflare, "digitalocean": digitalocean,
	"dnsimple": dnsimple, "dnsmadeeasy": dnsmadeeasy, "dnspod": dnspod, "dreamhost": dreamhost, "gandi": gandi,
	"godaddy": godaddy, "google-cloud": googleCloud, "hetzner": hetzner, "hostinger": hostinger, "ionos": ionos,
	"linode": linode, "luadns": luadns, "mythic-beasts": mythicBeasts, "name-com": nameCom, "namesilo": namesilo,
	"nearlyfreespeech": nearlyFreeSpeech, "netcup": netcup, "netlify": netlify, "ns1": ns1, "porkbun": porkbun,
	"powerdns": powerdns, "rfc2136": rfc2136, "route53": route53, "scaleway": scaleway, "servercow": servercow,
	"spaceship": spaceship, "transip": transip, "vercel": vercel, "vultr": vultr,
}

func (u *Updater) viaHost(ctx context.Context, s services.Service, d api.DynamicDns, l login, ips []netip.Addr) error {
	c := &caller{u: u, ctx: ctx, login: l, head: map[string]string{}}
	name := fqdn(d)
	for _, ip := range ips {
		err := errors.New("this is not the name of a domain or in one")
		for _, zone := range zones(name) {
			err = hosts[s.Code](c, change{name: name, zone: zone, sub: below(name, zone), typ: typeOf(ip), ip: ip.String()})
			var n notHere
			if !errors.As(err, &n) {
				break
			}
		}
		if err != nil {
			return errors.New(hide(s.Name+": "+err.Error(), l.password))
		}
	}
	return nil
}

// zones returns the domains that a name can be in, the longest first.
func zones(name string) []string {
	var out []string
	for rest := name; strings.Contains(rest, "."); _, rest, _ = strings.Cut(rest, ".") {
		if suffix, official := publicsuffix.PublicSuffix(rest); official && suffix == rest {
			break // nobody has a domain such as co.uk
		}
		out = append(out, rest)
	}
	return out
}

// notHere says that a domain is not in the account. The name can be in one above it.
type notHere struct{ error }

var noZone = notHere{errors.New("this account does not have the domain")}

// elsewhere marks an error of looking for a domain, if it can mean that it is not there.
func elsewhere(err error) error {
	var a answer
	if errors.As(err, &a) && a.code/100 == 4 && a.code != http.StatusUnauthorized && a.code != http.StatusTooManyRequests {
		return notHere{err}
	}
	return err
}

// answer is an answer of a service that is not a success.
type answer struct {
	code int
	text string
}

func (a answer) Error() string { return fmt.Sprintf("the service answered %d %s", a.code, a.text) }

func missing(err error) bool {
	var a answer
	return errors.As(err, &a) && a.code == http.StatusNotFound
}

// caller talks to one service.
type caller struct {
	login
	u    *Updater
	ctx  context.Context
	head map[string]string
	sign func(r *http.Request, body []byte)
}

func (c *caller) bearer() { c.head["Authorization"] = "Bearer " + c.password }

// do sends in, which is JSON unless it is a form or bytes, and reads the JSON of the answer into out.
func (c *caller) do(method, to string, in, out any) error {
	var body []byte
	kind := "application/json"
	switch x := in.(type) {
	case nil:
	case url.Values:
		body, kind = []byte(x.Encode()), "application/x-www-form-urlencoded"
	case []byte:
		body = x
	default:
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	r, err := http.NewRequestWithContext(c.ctx, method, to, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address of the service is not valid")
	}
	r.Header.Set("Accept", "application/json")
	if in != nil {
		r.Header.Set("Content-Type", kind)
	}
	for k, v := range c.head {
		r.Header.Set(k, v)
	}
	if c.sign != nil {
		c.sign(r, body)
	}
	code, b, err := c.u.send(r)
	if err != nil {
		return err
	}
	if code/100 != 2 {
		return answer{code, reason(b)}
	}
	if raw, ok := out.(*[]byte); ok {
		*raw = b
		return nil
	}
	if out == nil {
		return nil
	}
	if json.Unmarshal(b, out) != nil {
		return errors.New("the answer of the service was not understood")
	}
	return nil
}

// reason finds the sentence in an answer that says what is wrong.
func reason(b []byte) string {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return short(b)
	}
	var find func(v any) string
	find = func(v any) string {
		switch x := v.(type) {
		case string:
			return x
		case []any:
			if len(x) > 0 {
				return find(x[0])
			}
		case map[string]any:
			for _, k := range []string{"message", "Message", "error_description", "error", "errors", "detail", "reason", "msg"} {
				if s := find(x[k]); s != "" {
					return s
				}
			}
		}
		return ""
	}
	if s := find(v); s != "" {
		return short([]byte(s))
	}
	return short(b)
}

// text is a string or number in JSON.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	if bytes.HasPrefix(b, []byte(`"`)) {
		return json.Unmarshal(b, (*string)(t))
	}
	if string(b) != "null" {
		*t = text(b)
	}
	return nil
}

// found is a record that exists.
type found struct{ id, value string }

// put changes the first of the records that exist, or makes one.
func put(have []found, ip string, create func() error, update func(id string) error) error {
	if len(have) == 0 {
		return create()
	}
	if same(have[0].value, ip) {
		return nil
	}
	return update(have[0].id)
}

// same compares addresses, which IPv6 allows to write in several ways.
func same(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	return err1 == nil && err2 == nil && x == y
}

func esc(s string) string { return url.PathEscape(s) }

func cloudflare(c *caller, x change) error {
	c.bearer()
	const base = "https://api.cloudflare.com/client/v4/zones"
	type item struct{ ID, Content string }
	type list struct {
		Success bool
		Errors  []struct{ Message string }
		Result  []item
	}
	get := func(to string, out *list) error {
		if err := c.do("GET", to, nil, out); err != nil {
			return err
		}
		if !out.Success && len(out.Errors) > 0 {
			return errors.New(out.Errors[0].Message)
		}
		return nil
	}
	var zs, rs list
	if err := get(base+"?name="+url.QueryEscape(x.zone), &zs); err != nil {
		return err
	}
	if len(zs.Result) == 0 {
		return notHere{errors.New("the API token cannot see the zone of this name")}
	}
	at := base + "/" + esc(zs.Result[0].ID) + "/dns_records"
	if err := get(at+"?type="+x.typ+"&name="+url.QueryEscape(x.name), &rs); err != nil {
		return err
	}
	var have []found
	for _, r := range rs.Result {
		have = append(have, found{r.ID, r.Content})
	}
	return put(have, x.ip, func() error {
		return c.do("POST", at, map[string]any{"type": x.typ, "name": x.name, "content": x.ip, "ttl": 60, "proxied": false}, nil)
	}, func(id string) error {
		return c.do("PATCH", at+"/"+esc(id), map[string]any{"content": x.ip}, nil)
	})
}

func digitalocean(c *caller, x change) error {
	c.bearer()
	at := "https://api.digitalocean.com/v2/domains/" + esc(x.zone) + "/records"
	var rs struct {
		Records []struct {
			ID   text
			Data string
		} `json:"domain_records"`
	}
	if err := c.do("GET", at+"?type="+x.typ+"&name="+url.QueryEscape(x.name), nil, &rs); err != nil {
		return elsewhere(err)
	}
	var have []found
	for _, r := range rs.Records {
		have = append(have, found{string(r.ID), r.Data})
	}
	return put(have, x.ip, func() error {
		return c.do("POST", at, map[string]any{"type": x.typ, "name": x.at(), "data": x.ip, "ttl": 60}, nil)
	}, func(id string) error {
		return c.do("PUT", at+"/"+esc(id), map[string]any{"type": x.typ, "name": x.at(), "data": x.ip}, nil)
	})
}

func hetzner(c *caller, x change) error {
	c.bearer()
	zone := "https://api.hetzner.cloud/v1/zones/" + esc(x.zone)
	if err := c.do("GET", zone, nil, nil); err != nil {
		return elsewhere(err)
	}
	values := []map[string]string{{"value": x.ip}}
	set := zone + "/rrsets/" + esc(x.at()) + "/" + x.typ
	err := c.do("GET", set, nil, nil)
	if missing(err) {
		return c.do("POST", zone+"/rrsets", map[string]any{"name": x.at(), "type": x.typ, "ttl": 60, "records": values}, nil)
	}
	if err != nil {
		return err
	}
	return c.do("POST", set+"/actions/set_records", map[string]any{"records": values}, nil)
}

func gandi(c *caller, x change) error {
	c.bearer()
	zone := "https://api.gandi.net/v5/livedns/domains/" + esc(x.zone)
	if err := c.do("GET", zone, nil, nil); err != nil {
		return elsewhere(err)
	}
	return c.do("PUT", zone+"/records/"+esc(x.at())+"/"+x.typ, map[string]any{"rrset_values": []string{x.ip}, "rrset_ttl": 300}, nil)
}

func godaddy(c *caller, x change) error {
	c.head["Authorization"] = "sso-key " + c.username + ":" + c.password
	at := "https://api.godaddy.com/v1/domains/" + esc(x.zone) + "/records/" + x.typ + "/" + esc(x.at())
	if err := c.do("GET", at, nil, nil); err != nil {
		return elsewhere(err)
	}
	return c.do("PUT", at, []map[string]any{{"data": x.ip, "ttl": 600}}, nil)
}

func porkbun(c *caller, x change) error {
	const base = "https://api.porkbun.com/api/json/v3/dns/"
	in := func(more map[string]string) map[string]string {
		out := map[string]string{"apikey": c.username, "secretapikey": c.password}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	to := base + "retrieveByNameType/" + esc(x.zone) + "/" + x.typ
	if x.sub != "" {
		to += "/" + esc(x.sub)
	}
	var rs struct {
		Records []struct {
			ID      text
			Content string
		}
	}
	if err := c.do("POST", to, in(nil), &rs); err != nil {
		return elsewhere(err)
	}
	var have []found
	for _, r := range rs.Records {
		have = append(have, found{string(r.ID), r.Content})
	}
	want := in(map[string]string{"name": x.sub, "type": x.typ, "content": x.ip, "ttl": "600"})
	return put(have, x.ip, func() error {
		return c.do("POST", base+"create/"+esc(x.zone), want, nil)
	}, func(id string) error {
		return c.do("POST", base+"edit/"+esc(x.zone)+"/"+esc(id), want, nil)
	})
}

func linode(c *caller, x change) error {
	c.bearer()
	const base = "https://api.linode.com/v4/domains"
	var ds struct{ Data []struct{ ID text } }
	c.head["X-Filter"] = fmt.Sprintf(`{"domain": %q}`, x.zone)
	err := c.do("GET", base, nil, &ds)
	delete(c.head, "X-Filter")
	if err != nil {
		return err
	}
	if len(ds.Data) == 0 {
		return noZone
	}
	at := base + "/" + esc(string(ds.Data[0].ID)) + "/records"
	var rs struct {
		Data []struct {
			ID                 text
			Type, Name, Target string
		}
	}
	if err := c.do("GET", at+"?page_size=500", nil, &rs); err != nil {
		return err
	}
	var have []found
	for _, r := range rs.Data {
		if r.Type == x.typ && strings.EqualFold(r.Name, x.sub) {
			have = append(have, found{string(r.ID), r.Target})
		}
	}
	return put(have, x.ip, func() error {
		return c.do("POST", at, map[string]any{"type": x.typ, "name": x.sub, "target": x.ip, "ttl_sec": 300}, nil)
	}, func(id string) error {
		return c.do("PUT", at+"/"+esc(id), map[string]any{"target": x.ip}, nil)
	})
}

func vultr(c *caller, x change) error {
	c.bearer()
	at := "https://api.vultr.com/v2/domains/" + esc(x.zone) + "/records"
	var have []found
	for cursor, page := "", 0; page < 20; page++ {
		var rs struct {
			Records []struct{ ID, Type, Name, Data string }
			Meta    struct{ Links struct{ Next string } }
		}
		if err := c.do("GET", at+"?per_page=500&cursor="+url.QueryEscape(cursor), nil, &rs); err != nil {
			return elsewhere(err)
		}
		for _, r := range rs.Records {
			if r.Type == x.typ && strings.EqualFold(r.Name, x.sub) {
				have = append(have, found{r.ID, r.Data})
			}
		}
		if cursor = rs.Meta.Links.Next; cursor == "" {
			break
		}
	}
	return put(have, x.ip, func() error {
		return c.do("POST", at, map[string]any{"type": x.typ, "name": x.sub, "data": x.ip, "ttl": 300}, nil)
	}, func(id string) error {
		return c.do("PATCH", at+"/"+esc(id), map[string]any{"data": x.ip}, nil)
	})
}

func namesilo(c *caller, x change) error {
	call := func(what string, more url.Values) (have []found, err error) {
		q := url.Values{"version": {"1"}, "type": {"json"}, "key": {c.password}, "domain": {x.zone}}
		for k, v := range more {
			q[k] = v
		}
		var a struct {
			Reply struct {
				Code   text
				Detail string
				Record json.RawMessage `json:"resource_record"`
			}
		}
		if err := c.do("GET", "https://www.namesilo.com/api/"+what+"?"+q.Encode(), nil, &a); err != nil {
			return nil, err
		}
		if a.Reply.Code != "300" {
			err := errors.New(cmp.Or(a.Reply.Detail, "code "+string(a.Reply.Code)))
			if a.Reply.Code == "200" {
				return nil, notHere{err}
			}
			return nil, err
		}
		type item struct {
			ID    text `json:"record_id"`
			Type  string
			Host  string
			Value string
		}
		var rs []item
		if json.Unmarshal(a.Reply.Record, &rs) != nil {
			rs = make([]item, 1) // a single one comes without a list
			if json.Unmarshal(a.Reply.Record, &rs[0]) != nil {
				rs = nil
			}
		}
		for _, r := range rs {
			if r.Type == x.typ && strings.EqualFold(r.Host, x.name) {
				have = append(have, found{string(r.ID), r.Value})
			}
		}
		return have, nil
	}
	have, err := call("dnsListRecords", nil)
	if err != nil {
		return err
	}
	return put(have, x.ip, func() error {
		_, err := call("dnsAddRecord", url.Values{"rrtype": {x.typ}, "rrhost": {x.sub}, "rrvalue": {x.ip}, "rrttl": {"3600"}})
		return err
	}, func(id string) error {
		_, err := call("dnsUpdateRecord", url.Values{"rrid": {id}, "rrhost": {x.sub}, "rrvalue": {x.ip}, "rrttl": {"3600"}})
		return err
	})
}

// basic signs requests with the user name and password.
func (c *caller) basic() {
	c.sign = func(r *http.Request, _ []byte) { r.SetBasicAuth(c.username, c.password) }
}

func nameCom(c *caller, x change) error {
	c.basic()
	at := "https://api.name.com/v4/domains/" + esc(x.zone) + "/records"
	var have []found
	for page := "1"; page != "" && page != "0"; {
		var rs struct {
			Records []struct {
				ID                 text
				Type, Host, Answer string
			}
			NextPage text
		}
		if err := c.do("GET", at+"?perPage=1000&page="+page, nil, &rs); err != nil {
			return elsewhere(err)
		}
		for _, r := range rs.Records {
			if r.Type == x.typ && strings.EqualFold(strings.TrimPrefix(r.Host, "@"), x.sub) {
				have = append(have, found{string(r.ID), r.Answer})
			}
		}
		if page == string(rs.NextPage) {
			break
		}
		page = string(rs.NextPage)
	}
	want := map[string]any{"host": x.sub, "type": x.typ, "answer": x.ip, "ttl": 300}
	return put(have, x.ip, func() error { return c.do("POST", at, want, nil) },
		func(id string) error { return c.do("PUT", at+"/"+esc(id), want, nil) })
}

func dnsimple(c *caller, x change) error {
	c.bearer()
	const base = "https://api.dnsimple.com/v2/"
	type item struct{ ID text }
	var me struct{ Data struct{ Account *item } }
	if err := c.do("GET", base+"whoami", nil, &me); err != nil {
		return err
	}
	all := []item{}
	if me.Data.Account != nil {
		all = append(all, *me.Data.Account)
	} else {
		var as struct{ Data []item } // the token of a person, who can have several accounts
		if err := c.do("GET", base+"accounts", nil, &as); err != nil {
			return err
		}
		all = as.Data
	}
	err := error(noZone)
	for _, a := range all {
		at := base + esc(string(a.ID)) + "/zones/" + esc(x.zone) + "/records"
		var rs struct {
			Data []struct {
				ID      text
				Content string
			}
		}
		if err = c.do("GET", at+"?type="+x.typ+"&name="+url.QueryEscape(x.sub), nil, &rs); err != nil {
			err = elsewhere(err)
			continue
		}
		var have []found
		for _, r := range rs.Data {
			have = append(have, found{string(r.ID), r.Content})
		}
		return put(have, x.ip, func() error {
			return c.do("POST", at, map[string]any{"type": x.typ, "name": x.sub, "content": x.ip, "ttl": 60}, nil)
		}, func(id string) error {
			return c.do("PATCH", at+"/"+esc(id), map[string]any{"content": x.ip}, nil)
		})
	}
	return err
}

func luadns(c *caller, x change) error {
	c.basic()
	const base = "https://api.luadns.com/v1/zones"
	var zs []struct {
		ID   text
		Name string
	}
	if err := c.do("GET", base, nil, &zs); err != nil {
		return err
	}
	for _, z := range zs {
		if !strings.EqualFold(z.Name, x.zone) {
			continue
		}
		at := base + "/" + esc(string(z.ID)) + "/records"
		var rs []struct {
			ID                  text
			Name, Type, Content string
		}
		if err := c.do("GET", at, nil, &rs); err != nil {
			return err
		}
		var have []found
		for _, r := range rs {
			if r.Type == x.typ && strings.EqualFold(strings.TrimSuffix(r.Name, "."), x.name) {
				have = append(have, found{string(r.ID), r.Content})
			}
		}
		want := map[string]any{"name": x.name + ".", "type": x.typ, "content": x.ip, "ttl": 300}
		return put(have, x.ip, func() error { return c.do("POST", at, want, nil) },
			func(id string) error { return c.do("PUT", at+"/"+esc(id), want, nil) })
	}
	return noZone
}

func scaleway(c *caller, x change) error {
	c.head["X-Auth-Token"] = c.password
	const base = "https://api.scaleway.com/domain/v2beta1/dns-zones"
	var zs struct {
		Zones []json.RawMessage `json:"dns_zones"`
	}
	if err := c.do("GET", base+"?dns_zone="+url.QueryEscape(x.zone), nil, &zs); err != nil {
		return elsewhere(err)
	}
	if len(zs.Zones) == 0 {
		return noZone
	}
	return c.do("PATCH", base+"/"+esc(x.zone)+"/records", map[string]any{"changes": []any{map[string]any{"set": map[string]any{
		"id_fields": map[string]any{"name": x.sub, "type": x.typ},
		"records":   []any{map[string]any{"name": x.sub, "type": x.typ, "data": x.ip, "ttl": 300}},
	}}}}, nil)
}

func ns1(c *caller, x change) error {
	c.head["X-NSONE-Key"] = c.password
	zone := "https://api.nsone.net/v1/zones/" + esc(x.zone)
	if err := c.do("GET", zone+"?records=false", nil, nil); err != nil {
		return elsewhere(err)
	}
	at := zone + "/" + esc(x.name) + "/" + x.typ
	want := map[string]any{"zone": x.zone, "domain": x.name, "type": x.typ, "answers": []any{map[string]any{"answer": []string{x.ip}}}}
	err := c.do("GET", at, nil, nil)
	if missing(err) {
		want["ttl"] = 60
		return c.do("PUT", at, want, nil)
	}
	if err != nil {
		return err
	}
	return c.do("POST", at, want, nil)
}

func dnspod(c *caller, x change) error {
	call := func(what string, more url.Values, out any) error {
		more.Set("login_token", c.password)
		more.Set("format", "json")
		more.Set("domain", x.zone)
		var b []byte
		if err := c.do("POST", "https://dnsapi.cn/"+what, more, &b); err != nil {
			return err
		}
		var a struct {
			Status struct {
				Code    text
				Message string
			}
		}
		if json.Unmarshal(b, &a) != nil {
			return errors.New("the answer of the service was not understood")
		}
		switch a.Status.Code {
		case "1":
			if out != nil {
				return json.Unmarshal(b, out)
			}
			return nil
		case "10": // no such records
			return nil
		case "6", "7", "8", "9": // no such domain, or not ours
			return notHere{errors.New(a.Status.Message)}
		}
		return errors.New(a.Status.Message)
	}
	var rs struct {
		Records []struct {
			ID                      text
			Type, Name, Value, Line string
		}
	}
	if err := call("Record.List", url.Values{"sub_domain": {x.at()}, "record_type": {x.typ}}, &rs); err != nil {
		return err
	}
	var have []found
	line := "默认"
	for _, r := range rs.Records {
		if r.Type == x.typ && r.Name == x.at() {
			if len(have) == 0 {
				line = cmp.Or(r.Line, line)
			}
			have = append(have, found{string(r.ID), r.Value})
		}
	}
	want := url.Values{"sub_domain": {x.at()}, "record_type": {x.typ}, "record_line": {line}, "value": {x.ip}}
	return put(have, x.ip, func() error { return call("Record.Create", want, nil) }, func(id string) error {
		want.Set("record_id", id)
		return call("Record.Modify", want, nil)
	})
}

func servercow(c *caller, x change) error {
	c.head["X-Auth-Username"], c.head["X-Auth-Password"] = c.username, c.password
	at := "https://api.servercow.de/dns/v1/domains/" + esc(x.zone)
	if err := c.do("GET", at, nil, nil); err != nil {
		return elsewhere(err)
	}
	var a struct{ Message, Error string }
	if err := c.do("POST", at, map[string]any{"type": x.typ, "name": x.sub, "content": x.ip, "ttl": 300}, &a); err != nil {
		return err
	}
	if a.Message != "ok" {
		return errors.New(cmp.Or(a.Error, a.Message, "the service did not say that it worked"))
	}
	return nil
}

func bunny(c *caller, x change) error {
	c.head["AccessKey"] = c.password
	const base = "https://api.bunny.net/dnszone"
	var zs struct {
		Items []struct {
			ID     text `json:"Id"`
			Domain string
		}
	}
	if err := c.do("GET", base+"?page=1&perPage=1000&search="+url.QueryEscape(x.zone), nil, &zs); err != nil {
		return err
	}
	for _, z := range zs.Items {
		if !strings.EqualFold(z.Domain, x.zone) {
			continue
		}
		at := base + "/" + esc(string(z.ID))
		var rs struct {
			Records []struct {
				ID          text `json:"Id"`
				Type        int
				Name, Value string
			}
		}
		if err := c.do("GET", at, nil, &rs); err != nil {
			return err
		}
		typ := map[string]int{"A": 0, "AAAA": 1}[x.typ]
		var have []found
		for _, r := range rs.Records {
			if r.Type == typ && strings.EqualFold(r.Name, x.sub) {
				have = append(have, found{string(r.ID), r.Value})
			}
		}
		return put(have, x.ip, func() error {
			return c.do("PUT", at+"/records", map[string]any{"Type": typ, "Name": x.sub, "Value": x.ip, "Ttl": 300}, nil)
		}, func(id string) error {
			return c.do("POST", at+"/records/"+esc(id), map[string]any{"Id": json.Number(id), "Type": typ, "Name": x.sub, "Value": x.ip}, nil)
		})
	}
	return noZone
}

// replace adds the new record before it removes the old ones, for services that cannot change one.
func replace(have []found, ip string, add func() error, remove func(found) error) error {
	there := false
	for _, r := range have {
		there = there || same(r.value, ip)
	}
	if !there {
		if err := add(); err != nil {
			return err
		}
	}
	for _, r := range have {
		if !same(r.value, ip) {
			if err := remove(r); err != nil && !missing(err) {
				return err
			}
		}
	}
	return nil
}

func dreamhost(c *caller, x change) error {
	call := func(cmd string, more url.Values, out any) error {
		more.Set("key", c.password)
		more.Set("cmd", cmd)
		more.Set("format", "json")
		var a struct {
			Result string
			Data   json.RawMessage
		}
		if err := c.do("GET", "https://api.dreamhost.com/?"+more.Encode(), nil, &a); err != nil {
			return err
		}
		if a.Result != "success" {
			return errors.New(reason(a.Data))
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(a.Data, out)
	}
	var rs []struct {
		Type, Record, Value, Zone string
		Editable                  text
	}
	if err := call("dns-list_records", url.Values{}, &rs); err != nil {
		return err
	}
	var have []found
	known := false
	for _, r := range rs {
		known = known || strings.EqualFold(r.Zone, x.zone)
		if r.Type == x.typ && strings.EqualFold(r.Record, x.name) && r.Editable != "0" {
			have = append(have, found{value: r.Value})
		}
	}
	if !known {
		return noZone
	}
	with := func(ip string) url.Values { return url.Values{"record": {x.name}, "type": {x.typ}, "value": {ip}} }
	return replace(have, x.ip, func() error { return call("dns-add_record", with(x.ip), nil) },
		func(r found) error { return call("dns-remove_record", with(r.value), nil) })
}

func netlify(c *caller, x change) error {
	c.bearer()
	at := "https://api.netlify.com/api/v1/dns_zones/" + esc(strings.ReplaceAll(x.zone, ".", "_")) + "/dns_records"
	var rs []struct{ ID, Hostname, Type, Value string }
	if err := c.do("GET", at, nil, &rs); err != nil {
		return elsewhere(err)
	}
	var have []found
	for _, r := range rs {
		if r.Type == x.typ && strings.EqualFold(r.Hostname, x.name) {
			have = append(have, found{r.ID, r.Value})
		}
	}
	return replace(have, x.ip, func() error {
		return c.do("POST", at, map[string]any{"type": x.typ, "hostname": x.name, "value": x.ip, "ttl": 300}, nil)
	}, func(r found) error { return c.do("DELETE", at+"/"+esc(r.id), nil, nil) })
}

func spaceship(c *caller, x change) error {
	c.head["X-Api-Key"], c.head["X-Api-Secret"] = c.username, c.password
	at := "https://spaceship.dev/api/v1/dns/records/" + esc(x.zone)
	type item struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Address string `json:"address"`
		TTL     int    `json:"ttl,omitempty"`
	}
	var have []found
	for skip := 0; ; skip += 500 {
		var rs struct {
			Items []item
			Total int
		}
		if err := c.do("GET", fmt.Sprintf("%s?take=500&skip=%d", at, skip), nil, &rs); err != nil {
			return elsewhere(err)
		}
		for _, r := range rs.Items {
			if r.Type == x.typ && strings.EqualFold(r.Name, x.at()) {
				have = append(have, found{value: r.Address})
			}
		}
		if len(rs.Items) == 0 || skip+500 >= rs.Total {
			break
		}
	}
	return replace(have, x.ip, func() error {
		return c.do("PUT", at, map[string]any{"force": true, "items": []item{{x.typ, x.at(), x.ip, 300}}}, nil)
	}, func(r found) error { return c.do("DELETE", at, []item{{x.typ, x.at(), r.value, 0}}, nil) })
}

func hostinger(c *caller, x change) error {
	c.bearer()
	at := "https://developers.hostinger.com/api/dns/v1/zones/" + esc(x.zone)
	if err := c.do("GET", at, nil, nil); err != nil {
		return elsewhere(err)
	}
	// This replaces only the records with the same name and type.
	return c.do("PUT", at, map[string]any{"overwrite": true, "zone": []any{map[string]any{
		"name": x.at(), "type": x.typ, "ttl": 300, "records": []any{map[string]string{"content": x.ip}},
	}}}, nil)
}

func vercel(c *caller, x change) error {
	c.bearer()
	team := ""
	if c.username != "" {
		team = "teamId=" + url.QueryEscape(c.username)
	}
	const base = "https://api.vercel.com/"
	at := "/domains/" + esc(x.zone) + "/records?" + team
	var have []found
	for until, page := "", 0; page < 20; page++ {
		var rs struct {
			Records    []struct{ ID, Name, Type, Value string }
			Pagination struct{ Next text }
		}
		if err := c.do("GET", base+"v4"+at+"&limit=100"+until, nil, &rs); err != nil {
			return elsewhere(err)
		}
		for _, r := range rs.Records {
			if r.Type == x.typ && strings.EqualFold(r.Name, x.sub) {
				have = append(have, found{r.ID, r.Value})
			}
		}
		if rs.Pagination.Next == "" {
			break
		}
		until = "&until=" + url.QueryEscape(string(rs.Pagination.Next))
	}
	return put(have, x.ip, func() error {
		return c.do("POST", base+"v2"+at, map[string]any{"name": x.sub, "type": x.typ, "value": x.ip, "ttl": 60}, nil)
	}, func(id string) error {
		return c.do("PATCH", base+"v1/domains/records/"+esc(id)+"?"+team, map[string]any{"value": x.ip}, nil)
	})
}

func ionos(c *caller, x change) error {
	c.head["X-API-Key"] = c.password
	const base = "https://api.hosting.ionos.com/dns/v1/zones"
	var zs []struct{ ID, Name string }
	if err := c.do("GET", base, nil, &zs); err != nil {
		return err
	}
	for _, z := range zs {
		if !strings.EqualFold(z.Name, x.zone) {
			continue
		}
		at := base + "/" + esc(z.ID)
		var rs struct {
			Records []struct{ ID, Name, Type, Content string }
		}
		if err := c.do("GET", at+"?recordType="+x.typ+"&recordName="+url.QueryEscape(x.name), nil, &rs); err != nil {
			return err
		}
		var have []found
		for _, r := range rs.Records {
			if r.Type == x.typ && strings.EqualFold(r.Name, x.name) {
				have = append(have, found{r.ID, r.Content})
			}
		}
		return put(have, x.ip, func() error {
			return c.do("POST", at+"/records", []any{map[string]any{"name": x.name, "type": x.typ, "content": x.ip, "ttl": 300}}, nil)
		}, func(id string) error {
			return c.do("PUT", at+"/records/"+esc(id), map[string]any{"content": x.ip, "ttl": 300, "prio": 0, "disabled": false}, nil)
		})
	}
	return noZone
}

func mythicBeasts(c *caller, x change) error {
	c.basic()
	zone := "https://api.mythic-beasts.com/dns/v2/zones/" + esc(x.zone) + "/records"
	if err := c.do("GET", zone, nil, nil); err != nil {
		return elsewhere(err)
	}
	return c.do("PUT", zone+"/"+esc(x.at())+"/"+x.typ, map[string]any{"records": []any{map[string]any{"host": x.at(), "type": x.typ, "ttl": 300, "data": x.ip}}}, nil)
}

func powerdns(c *caller, x change) error {
	c.head["X-API-Key"] = c.password
	server := cmp.Or(c.settings["pdns-server-name"], "localhost")
	at := strings.TrimSuffix(strings.TrimSuffix(c.address, "/"), "/api/v1") + "/api/v1/servers/" + esc(server) + "/zones/" + esc(x.zone+".")
	if err := c.do("GET", at+"?rrsets=false", nil, nil); err != nil {
		return elsewhere(err)
	}
	return c.do("PATCH", at, map[string]any{"rrsets": []any{map[string]any{
		"name": x.name + ".", "type": x.typ, "ttl": 60, "changetype": "REPLACE",
		"records": []any{map[string]any{"content": x.ip, "disabled": false}},
	}}}, nil)
}

func netcup(c *caller, x change) error {
	id := map[string]any{"customernumber": c.settings["netcup-customer-number"], "apikey": c.settings["netcup-api-key"]}
	call := func(action string, more map[string]any, out any) error {
		p := map[string]any{}
		for _, m := range []map[string]any{id, more} {
			for k, v := range m {
				p[k] = v
			}
		}
		var a struct {
			Status, LongMessage, ShortMessage string
			StatusCode                        int
			ResponseData                      json.RawMessage
		}
		if err := c.do("POST", "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON", map[string]any{"action": action, "param": p}, &a); err != nil {
			return err
		}
		if a.Status != "success" {
			return answer{a.StatusCode, cmp.Or(a.LongMessage, a.ShortMessage)}
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(a.ResponseData, out)
	}
	var s struct{ APISessionID string }
	if err := call("login", map[string]any{"apipassword": c.settings["netcup-api-password"]}, &s); err != nil {
		return err
	}
	id["apisessionid"] = s.APISessionID
	defer func() { _ = call("logout", nil, nil) }()
	var rs struct {
		DNSRecords []struct {
			ID                          text
			Hostname, Type, Destination string
		}
	}
	if err := call("infoDnsRecords", map[string]any{"domainname": x.zone}, &rs); err != nil {
		return elsewhere(err)
	}
	var have []found
	for _, r := range rs.DNSRecords {
		if r.Type == x.typ && strings.EqualFold(r.Hostname, x.at()) {
			have = append(have, found{string(r.ID), r.Destination})
		}
	}
	set := func(id string) error {
		r := map[string]any{"hostname": x.at(), "type": x.typ, "destination": x.ip}
		if id != "" {
			r["id"] = id
		}
		return call("updateDnsRecords", map[string]any{"domainname": x.zone, "dnsrecordset": map[string]any{"dnsrecords": []any{r}}}, nil)
	}
	return put(have, x.ip, func() error { return set("") }, set)
}
