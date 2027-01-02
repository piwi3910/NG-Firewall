package feeds

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// Lists that need a key of the user, and servers that speak TAXII or MISP. What
// is asked never says anything about the network here: only the key goes out.

const (
	// maxPages limits how long a server can keep answering that there is more.
	maxPages = 200
	// least is the risk from which Recorded Future calls an address malicious.
	least = 65
)

// Access is what a download needs besides its address.
type Access struct {
	URL, Username, Key, Header string
}

// Secret reports whether something must not go to another server.
func (a Access) Secret() bool { return a.Key != "" || a.Username != "" }

func (a Access) sign(r *http.Request) {
	switch {
	case a.Username != "":
		r.SetBasicAuth(a.Username, a.Key)
	case a.Key == "":
	case a.Header != "":
		r.Header.Set(a.Header, a.Key)
	default:
		r.Header.Set("Authorization", "Bearer "+a.Key)
	}
}

// Plain leaves the address out of an error, because it can have a key in it.
func Plain(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}

// Stay makes a client that does not follow to another server, which would get the key.
func Stay(c *http.Client) *http.Client {
	out := *c
	out.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host {
			return errors.New("the server sends us to another one, which must not get the key")
		}
		if len(via) >= 10 {
			return errors.New("the server keeps sending us on")
		}
		return nil
	}
	return &out
}

// Answer says what went wrong by the status of an answer, or nothing.
func Answer(r *http.Response) error {
	switch r.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("the server refused the key or account: %s", r.Status)
	case http.StatusTooManyRequests:
		return errors.New("the server wants fewer downloads. Use a longer refresh time")
	}
	return fmt.Errorf("download failed: %s", r.Status)
}

// source downloads from one server.
type source struct {
	client *http.Client
	access Access
}

func (s source) ask(ctx context.Context, method, address, accept string, body []byte) ([]byte, http.Header, error) {
	r, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return nil, nil, Plain(err)
	}
	s.access.sign(r)
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	c := s.client
	if s.access.Secret() {
		c = Stay(c)
	}
	resp, err := c.Do(r)
	if err != nil {
		return nil, nil, fmt.Errorf("download failed: %w", Plain(err))
	}
	defer resp.Body.Close()
	if err := Answer(resp); err != nil {
		return nil, nil, err
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("download failed: %w", Plain(err))
	}
	if len(b) > maxBytes {
		return nil, nil, fmt.Errorf("the list is larger than %d MB", maxBytes>>20)
	}
	return b, resp.Header, nil
}

// Download gets the addresses of a feed: a ready-made one, or a server of the user.
func Download(ctx context.Context, client *http.Client, f Feed, format api.AddressFormat, a Access) ([]ipset.Range, error) {
	s := source{client, a}
	switch format {
	case api.AddressFormatTaxii:
		return s.taxii(ctx)
	case api.AddressFormatMisp:
		return s.misp(ctx)
	}
	if f.fetch != nil {
		return f.fetch(ctx, s)
	}
	urls, parse := f.URLs, f.parse
	if len(urls) == 0 {
		b, _, err := s.ask(ctx, http.MethodGet, a.URL, "", nil)
		if err != nil {
			return nil, err
		}
		return detect(b)
	}
	var out []ipset.Range
	for _, u := range urls {
		b, _, err := s.ask(ctx, http.MethodGet, u, "", nil)
		if err != nil {
			return nil, err
		}
		part, err := read(bytes.NewReader(b), parse)
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
	}
	return ipset.Merge(out), nil
}

// entries collects addresses, and refuses what would block the whole internet.
type entries struct{ list []ipset.Range }

func (e *entries) add(v string) error {
	r, err := ipset.Parse(strings.TrimSpace(v))
	if err != nil || r == ipset.FromPrefix(netip.PrefixFrom(r.From, 0)) {
		return nil // one bad entry does not spoil the rest
	}
	if e.list = append(e.list, r); len(e.list) > maxEntries {
		return fmt.Errorf("the list has more than %d entries", maxEntries)
	}
	return nil
}

func (e *entries) done() ([]ipset.Range, error) { return ipset.Merge(e.list), nil }

// abuseipdb asks for the addresses that it is completely sure about, one per line.
func abuseipdb(ctx context.Context, s source) ([]ipset.Range, error) {
	s.access.Username, s.access.Header = "", "Key"
	b, _, err := s.ask(ctx, http.MethodGet, "https://api.abuseipdb.com/api/v2/blacklist", "text/plain", nil)
	if err != nil {
		return nil, err
	}
	return Read(bytes.NewReader(b))
}

func crowdsec(ctx context.Context, s source) ([]ipset.Range, error) {
	b, _, err := s.ask(ctx, http.MethodGet, s.access.URL, "text/plain", nil)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, errors.New("the integration has no blocklists yet. Subscribe it to some in the CrowdSec console")
	}
	return Read(bytes.NewReader(b))
}

const otxStart = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since="

// otx reads the reports that the account follows, of the last 90 days.
func otx(ctx context.Context, s source) ([]ipset.Range, error) {
	s.access.Username, s.access.Header = "", "X-OTX-API-KEY"
	next := otxStart + time.Now().AddDate(0, 0, -90).Format("2006-01-02")
	var out entries
	for n := 0; next != ""; n++ {
		u, err := url.Parse(next)
		if err != nil || u.Scheme != "https" || u.Host != "otx.alienvault.com" || n == maxPages {
			return nil, errors.New("the server has an unusable next page")
		}
		b, _, err := s.ask(ctx, http.MethodGet, next, "application/json", nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Results []struct {
				Indicators []struct{ Indicator, Type string }
			}
			Next string
		}
		if err := json.Unmarshal(b, &page); err != nil || page.Results == nil {
			return nil, errors.New("the download is not a list of reports")
		}
		for _, r := range page.Results {
			for _, i := range r.Indicators {
				if i.Type == "IPv4" || i.Type == "IPv6" || i.Type == "CIDR" {
					if err := out.add(i.Indicator); err != nil {
						return nil, err
					}
				}
			}
		}
		next = page.Next
	}
	return out.done()
}

func recordedFuture(ctx context.Context, s source) ([]ipset.Range, error) {
	s.access.Username, s.access.Header = "", "X-RFToken"
	b, _, err := s.ask(ctx, http.MethodGet, "https://api.recordedfuture.com/v2/ip/risklist?format=csv%2Fsplunk", "", nil)
	if err != nil {
		return nil, err
	}
	return riskList(b)
}

func riskList(b []byte) ([]ipset.Range, error) {
	rows := csv.NewReader(bytes.NewReader(b))
	rows.FieldsPerRecord, rows.LazyQuotes = -1, true
	head, err := rows.Read()
	if err != nil || len(head) < 2 || head[0] != "Name" || head[1] != "Risk" {
		return nil, errors.New("the download is not a risk list")
	}
	var out entries
	for {
		w, err := rows.Read()
		if errors.Is(err, io.EOF) {
			return out.done()
		} else if err != nil {
			return nil, errors.New("the risk list is not complete")
		}
		if len(w) < 2 {
			continue
		}
		if n, err := strconv.Atoi(w[1]); err == nil && n >= least {
			if err := out.add(w[0]); err != nil {
				return nil, err
			}
		}
	}
}

const taxiiType = "application/taxii+json;version=2.1"

// Patterns compare one thing, or several of which one is enough.
var (
	stixAddress = regexp.MustCompile(`ipv[46]-addr:value\s*=\s*'([^']+)'`)
	stixMore    = regexp.MustCompile(`\b(AND|FOLLOWEDBY|NOT)\b|!=`)
)

// taxii reads the indicators in a collection of a TAXII 2.1 server.
func (s source) taxii(ctx context.Context) ([]ipset.Range, error) {
	base, err := url.Parse(s.access.URL)
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	if !strings.HasSuffix(strings.TrimRight(base.Path, "/"), "/objects") {
		base = base.JoinPath("objects")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/"
	q := base.Query()
	q.Set("limit", "1000")
	q.Set("match[type]", "indicator")
	var out entries
	for n := 0; ; n++ {
		base.RawQuery = q.Encode()
		b, head, err := s.ask(ctx, http.MethodGet, base.String(), taxiiType, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			More    bool
			Next    string
			Objects []struct {
				Type, Pattern string
				PatternType   string    `json:"pattern_type"`
				Until         time.Time `json:"valid_until"`
				Revoked       bool
			}
		}
		if err := json.Unmarshal(b, &page); err != nil || !strings.Contains(head.Get("Content-Type"), "json") {
			return nil, errors.New("the server did not answer like a TAXII 2.1 collection")
		}
		for _, o := range page.Objects {
			if o.Type != "indicator" || o.Revoked || o.PatternType != "stix" && o.PatternType != "" || !o.Until.IsZero() && o.Until.Before(time.Now()) || stixMore.MatchString(o.Pattern) {
				continue
			}
			for _, m := range stixAddress.FindAllStringSubmatch(o.Pattern, -1) {
				if err := out.add(m[1]); err != nil {
					return nil, err
				}
			}
		}
		if !page.More {
			return out.done()
		}
		if after := head.Get("X-TAXII-Date-Added-Last"); page.Next != "" {
			q.Set("next", page.Next)
		} else if after != "" && after != q.Get("added_after") {
			q.Set("added_after", after)
		} else {
			return nil, errors.New("the server has more, but does not say how to get it")
		}
		if n == maxPages {
			return nil, errors.New("the collection is too large")
		}
	}
}

// misp asks a MISP server for published addresses that are meant for detection.
func (s source) misp(ctx context.Context) ([]ipset.Range, error) {
	u, err := url.Parse(s.access.URL)
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	if !strings.HasSuffix(u.Path, "/attributes/restSearch") {
		u = u.JoinPath("attributes", "restSearch")
	}
	s.access.Username, s.access.Header = "", "Authorization"
	b, _, err := s.ask(ctx, http.MethodPost, u.String(), "text/plain, application/json",
		[]byte(`{"returnFormat":"text","type":["ip-src","ip-dst"],"to_ids":true,"published":true,"enforceWarninglist":true}`))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil // nothing fits, which is not an error
	}
	return Read(bytes.NewReader(b))
}
