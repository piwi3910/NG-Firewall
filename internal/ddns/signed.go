package ddns

import (
	"cmp"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"
)

// The services here want each request signed, or a ticket first.

func hmac256(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

func hex256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// amazon signs a request to a service of Amazon, version 4 of its way.
func amazon(r *http.Request, body []byte, key, secret, region, service string, now time.Time) {
	stamp, day := now.UTC().Format("20060102T150405Z"), now.UTC().Format("20060102")
	r.Header.Set("X-Amz-Date", stamp)
	canonical := strings.Join([]string{r.Method, cmp.Or(r.URL.EscapedPath(), "/"), strings.ReplaceAll(r.URL.Query().Encode(), "+", "%20"),
		"host:" + r.URL.Host, "x-amz-date:" + stamp, "", "host;x-amz-date", hex256(body)}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	k := []byte("AWS4" + secret)
	for _, s := range []string{day, region, service, "aws4_request"} {
		k = hmac256(k, s)
	}
	sig := hex.EncodeToString(hmac256(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hex256([]byte(canonical))))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+key+"/"+scope+", SignedHeaders=host;x-amz-date, Signature="+sig)
}

func route53(c *caller, x change) error {
	c.sign = func(r *http.Request, body []byte) {
		amazon(r, body, c.username, c.password, "us-east-1", "route53", time.Now())
	}
	call := func(method, to string, in, out any) error {
		var b, body []byte
		if in != nil {
			var err error
			if body, err = xml.Marshal(in); err != nil {
				return err
			}
			c.head["Content-Type"] = "application/xml"
		}
		err := c.do(method, "https://route53.amazonaws.com/2013-04-01/"+to, body, &b)
		var a answer
		if errors.As(err, &a) {
			// The reason is in XML.
			if _, rest, ok := strings.Cut(a.text, "<Message>"); ok {
				a.text, _, _ = strings.Cut(rest, "</Message>")
			}
			return a
		}
		if err != nil || out == nil {
			return err
		}
		if xml.Unmarshal(b, out) != nil {
			return errors.New("the answer of the service was not understood")
		}
		return nil
	}
	id := c.settings["aws-hosted-zone-id"]
	if id == "" {
		var zs struct {
			Zones []struct {
				ID      string `xml:"Id"`
				Name    string
				Private bool `xml:"Config>PrivateZone"`
			} `xml:"HostedZones>HostedZone"`
		}
		if err := call("GET", "hostedzonesbyname?dnsname="+url.QueryEscape(x.zone+"."), nil, &zs); err != nil {
			return err
		}
		for _, z := range zs.Zones {
			if z.Name == x.zone+"." && !z.Private {
				id = z.ID
				break
			}
		}
		if id == "" {
			return noZone
		}
	}
	type set struct {
		Name, Type string
		TTL        int
		Value      string `xml:"ResourceRecords>ResourceRecord>Value"`
	}
	type request struct {
		XMLName xml.Name `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
		Action  string   `xml:"ChangeBatch>Changes>Change>Action"`
		Set     set      `xml:"ChangeBatch>Changes>Change>ResourceRecordSet"`
	}
	return call("POST", "hostedzone/"+esc(strings.TrimPrefix(id, "/hostedzone/"))+"/rrset", request{Action: "UPSERT", Set: set{x.name + ".", x.typ, 60, x.ip}}, nil)
}

func alibaba(c *caller, x change) error {
	quote := func(s string) string {
		return strings.NewReplacer("+", "%20", "*", "%2A", "%7E", "~").Replace(url.QueryEscape(s))
	}
	call := func(action string, more map[string]string, out any) error {
		q := url.Values{
			"Action": {action}, "AccessKeyId": {c.username}, "Format": {"JSON"}, "Version": {"2015-01-09"}, "SignatureMethod": {"HMAC-SHA1"},
			"SignatureVersion": {"1.0"}, "SignatureNonce": {rand.Text()}, "Timestamp": {time.Now().UTC().Format("2006-01-02T15:04:05Z")},
		}
		if t := c.settings["alicloud-security-token"]; t != "" {
			q.Set("SecurityToken", t)
		}
		for k, v := range more {
			q.Set(k, v)
		}
		text := strings.NewReplacer("+", "%20", "*", "%2A", "%7E", "~").Replace(q.Encode())
		h := hmac.New(sha1.New, []byte(c.password+"&"))
		h.Write([]byte("GET&%2F&" + quote(text)))
		return c.do("GET", "https://alidns.aliyuncs.com/?"+text+"&Signature="+quote(base64.StdEncoding.EncodeToString(h.Sum(nil))), nil, out)
	}
	var rs struct {
		DomainRecords struct {
			Record []struct {
				RecordID        text `json:"RecordId"`
				RR, Type, Value string
			}
		}
	}
	if err := call("DescribeDomainRecords", map[string]string{"DomainName": x.zone, "RRKeyWord": x.at(), "TypeKeyWord": x.typ, "PageSize": "500"}, &rs); err != nil {
		return elsewhere(err)
	}
	var have []found
	for _, r := range rs.DomainRecords.Record {
		if r.Type == x.typ && strings.EqualFold(r.RR, x.at()) {
			have = append(have, found{string(r.RecordID), r.Value})
		}
	}
	return put(have, x.ip, func() error {
		return call("AddDomainRecord", map[string]string{"DomainName": x.zone, "RR": x.at(), "Type": x.typ, "Value": x.ip}, nil)
	}, func(id string) error {
		return call("UpdateDomainRecord", map[string]string{"RecordId": id, "RR": x.at(), "Type": x.typ, "Value": x.ip}, nil)
	})
}

func dnsmadeeasy(c *caller, x change) error {
	c.sign = func(r *http.Request, _ []byte) {
		now := time.Now().UTC().Format(http.TimeFormat)
		h := hmac.New(sha1.New, []byte(c.password))
		h.Write([]byte(now))
		r.Header.Set("x-dnsme-apiKey", c.username)
		r.Header.Set("x-dnsme-requestDate", now)
		r.Header.Set("x-dnsme-hmac", hex.EncodeToString(h.Sum(nil)))
	}
	const base = "https://api.dnsmadeeasy.com/V2.0/dns/managed/"
	var z struct{ ID text }
	if err := c.do("GET", base+"name?domainname="+url.QueryEscape(x.zone), nil, &z); err != nil {
		return elsewhere(err)
	}
	at := base + esc(string(z.ID)) + "/records"
	var rs struct {
		Data []struct {
			ID                text
			Type, Name, Value string
		}
	}
	if err := c.do("GET", at+"?type="+x.typ+"&recordName="+url.QueryEscape(x.sub), nil, &rs); err != nil {
		return err
	}
	var have []found
	for _, r := range rs.Data {
		if r.Type == x.typ && strings.EqualFold(r.Name, x.sub) {
			have = append(have, found{string(r.ID), r.Value})
		}
	}
	want := map[string]any{"name": x.sub, "type": x.typ, "value": x.ip, "ttl": 300, "gtdLocation": "DEFAULT"}
	return put(have, x.ip, func() error { return c.do("POST", at, want, nil) }, func(id string) error {
		want["id"] = json.Number(id)
		return c.do("PUT", at+"/"+esc(id), want, nil)
	})
}

func nearlyFreeSpeech(c *caller, x change) error {
	c.sign = func(r *http.Request, body []byte) {
		hash := func(b string) string {
			h := sha1.Sum([]byte(b))
			return hex.EncodeToString(h[:])
		}
		start := fmt.Sprintf("%s;%d;%s;", c.username, time.Now().Unix(), rand.Text()[:16])
		r.Header.Set("X-NFSN-Authentication", start+hash(start+c.password+";"+r.URL.Path+";"+hash(string(body))))
	}
	at := "https://api.nearlyfreespeech.net/dns/" + esc(x.zone) + "/"
	var rs []struct{ Name, Type, Data string }
	if err := c.do("POST", at+"listRRs", url.Values{"name": {x.sub}, "type": {x.typ}}, &rs); err != nil {
		return elsewhere(err)
	}
	var have []found
	for _, r := range rs {
		if r.Type == x.typ && strings.EqualFold(r.Name, x.sub) {
			have = append(have, found{value: r.Data})
		}
	}
	return replace(have, x.ip, func() error {
		return c.do("POST", at+"addRR", url.Values{"name": {x.sub}, "type": {x.typ}, "data": {x.ip}, "ttl": {"300"}}, nil)
	}, func(r found) error {
		return c.do("POST", at+"removeRR", url.Values{"name": {x.sub}, "type": {x.typ}, "data": {r.value}}, nil)
	})
}

func transip(c *caller, x change) error {
	const base = "https://api.transip.nl/v6/"
	if c.head["Authorization"] == "" {
		b, _ := pem.Decode([]byte(c.settings["transip-private-key-path"]))
		if b == nil {
			return errors.New("the private key of the DNS account is not valid")
		}
		var key *rsa.PrivateKey
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			key, _ = k.(*rsa.PrivateKey)
		} else if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			key = k
		}
		if key == nil {
			return errors.New("the private key of the DNS account is not an RSA key")
		}
		body, err := json.Marshal(map[string]any{"login": c.settings["transip-account-name"], "nonce": rand.Text(), "read_only": false,
			"expiration_time": "30 minutes", "label": "Kuvryn-Guard " + rand.Text()[:8], "global_key": true})
		if err != nil {
			return err
		}
		sum := sha512.Sum512(body)
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA512, sum[:])
		if err != nil {
			return err
		}
		c.head["Signature"] = base64.StdEncoding.EncodeToString(sig)
		var t struct{ Token string }
		err = c.do("POST", base+"auth", body, &t)
		delete(c.head, "Signature")
		if err != nil {
			return err
		}
		c.head["Authorization"] = "Bearer " + t.Token
	}
	at := base + "domains/" + esc(x.zone) + "/dns"
	type entry struct {
		Name    string `json:"name"`
		Expire  int    `json:"expire"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	var rs struct {
		Entries []entry `json:"dnsEntries"`
	}
	if err := c.do("GET", at, nil, &rs); err != nil {
		return elsewhere(err)
	}
	var have []found
	want := entry{x.at(), 300, x.typ, x.ip}
	for _, e := range rs.Entries {
		if e.Type == x.typ && strings.EqualFold(e.Name, x.at()) {
			have = append(have, found{value: e.Content})
			want.Expire = e.Expire // it finds the entry by name, type and lifetime
		}
	}
	// A change only works while there is one entry.
	if len(have) == 1 && !same(have[0].value, x.ip) {
		return c.do("PATCH", at, map[string]any{"dnsEntry": want}, nil)
	}
	return replace(have, x.ip, func() error { return c.do("POST", at, map[string]any{"dnsEntry": want}, nil) }, func(r found) error {
		return c.do("DELETE", at, map[string]any{"dnsEntry": entry{want.Name, want.Expire, want.Type, r.value}}, nil)
	})
}

func googleCloud(c *caller, x change) error {
	var k struct {
		Email   string `json:"client_email"`
		Key     string `json:"private_key"`
		ID      string `json:"private_key_id"`
		Project string `json:"project_id"`
	}
	if json.Unmarshal([]byte(c.settings["gce-service-account-file"]), &k) != nil || k.Key == "" {
		return errors.New("the DNS account needs the key file of a service account")
	}
	if c.head["Authorization"] == "" {
		t, err := (&jwt.Config{Email: k.Email, PrivateKey: []byte(k.Key), PrivateKeyID: k.ID, TokenURL: "https://oauth2.googleapis.com/token",
			Scopes: []string{"https://www.googleapis.com/auth/ndev.clouddns.readwrite"}}).TokenSource(context.WithValue(c.ctx, oauth2.HTTPClient, c.u.client)).Token()
		if err != nil {
			var e *oauth2.RetrieveError
			if errors.As(err, &e) {
				return answer{http.StatusUnauthorized, reason(e.Body)}
			}
			return errors.New("Google did not accept the key of the service account")
		}
		c.head["Authorization"] = "Bearer " + t.AccessToken
	}
	base := "https://dns.googleapis.com/dns/v1/projects/" + esc(cmp.Or(c.settings["gce-project"], k.Project)) + "/managedZones"
	var zs struct {
		ManagedZones []struct{ Name, Visibility string }
	}
	if err := c.do("GET", base+"?dnsName="+url.QueryEscape(x.zone+"."), nil, &zs); err != nil {
		return err
	}
	for _, z := range zs.ManagedZones {
		if z.Visibility == "private" {
			continue
		}
		sets := base + "/" + esc(z.Name) + "/rrsets"
		at := sets + "/" + esc(x.name+".") + "/" + x.typ
		want := map[string]any{"name": x.name + ".", "type": x.typ, "ttl": 60, "rrdatas": []string{x.ip}}
		err := c.do("GET", at, nil, nil)
		if missing(err) {
			return c.do("POST", sets, want, nil)
		}
		if err != nil {
			return err
		}
		return c.do("PATCH", at, want, nil)
	}
	return noZone
}

func azure(c *caller, x change) error {
	s := c.settings
	if e := s["azure-environment"]; e != "" && !strings.HasPrefix(strings.ToLower(e), "public") {
		return errors.New("only the public cloud of Azure is supported here")
	}
	for name, label := range map[string]string{"azure-client-secret": "client secret", "azure-subscription-id": "subscription ID", "azure-resource-group": "resource group"} {
		if s[name] == "" {
			return fmt.Errorf("the DNS account needs the %s for this", label)
		}
	}
	if c.head["Authorization"] == "" {
		var t struct {
			Token string `json:"access_token"`
		}
		if err := c.do("POST", "https://login.microsoftonline.com/"+esc(s["azure-tenant-id"])+"/oauth2/v2.0/token", url.Values{
			"grant_type": {"client_credentials"}, "client_id": {s["azure-client-id"]}, "client_secret": {s["azure-client-secret"]}, "scope": {"https://management.azure.com/.default"},
		}, &t); err != nil {
			return err
		}
		c.head["Authorization"] = "Bearer " + t.Token
	}
	zone := "https://management.azure.com/subscriptions/" + esc(s["azure-subscription-id"]) + "/resourceGroups/" + esc(s["azure-resource-group"]) + "/providers/Microsoft.Network/dnsZones/" + esc(x.zone)
	const version = "?api-version=2018-05-01"
	if err := c.do("GET", zone+version, nil, nil); err != nil {
		return elsewhere(err)
	}
	p := map[string]any{"TTL": 60, "ARecords": []any{map[string]string{"ipv4Address": x.ip}}}
	if x.typ == "AAAA" {
		p = map[string]any{"TTL": 60, "AAAARecords": []any{map[string]string{"ipv6Address": x.ip}}}
	}
	return c.do("PUT", zone+"/"+x.typ+"/"+esc(x.at())+version, map[string]any{"properties": p}, nil)
}

// rfc2136 changes a record with the way that DNS itself has for it.
func rfc2136(c *caller, x change) error {
	server := c.server
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	key, alg := dns.Fqdn(strings.ToLower(c.username)), dns.Fqdn(cmp.Or(c.algorithm, "hmac-sha256"))
	talk := &dns.Client{Net: "tcp", Timeout: 10 * time.Second, TsigSecret: map[string]string{key: c.password}}
	ask := func(m *dns.Msg) (*dns.Msg, error) {
		m.SetTsig(key, alg, 300, time.Now().Unix())
		a, _, err := talk.ExchangeContext(c.ctx, m, server)
		if err != nil {
			return nil, err
		}
		return a, nil
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(x.zone), dns.TypeSOA)
	a, err := ask(m)
	if err != nil {
		return err
	}
	if a.Rcode == dns.RcodeNotAuth {
		return errors.New("the DNS server refused the key")
	}
	has := false
	for _, r := range a.Answer {
		has = has || r.Header().Rrtype == dns.TypeSOA && strings.EqualFold(r.Header().Name, dns.Fqdn(x.zone))
	}
	if !has {
		return notHere{errors.New("the DNS server does not have the domain of this name")}
	}
	r, err := dns.NewRR(fmt.Sprintf("%s 60 IN %s %s", dns.Fqdn(x.name), x.typ, x.ip))
	if err != nil {
		return err
	}
	m = new(dns.Msg)
	m.SetUpdate(dns.Fqdn(x.zone))
	m.RemoveRRset([]dns.RR{r})
	m.Insert([]dns.RR{r})
	if a, err = ask(m); err != nil {
		return err
	}
	if a.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("the DNS server answered %s", dns.RcodeToString[a.Rcode])
	}
	return nil
}
