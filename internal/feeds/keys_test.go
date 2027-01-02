package feeds

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// through sends all requests to one test server.
type through struct{ h http.Handler }

func (t through) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	t.h.ServeHTTP(w, r)
	return w.Result(), nil
}

func TestFeedsWithKeys(t *testing.T) {
	const misp, taxii = api.AddressFormatMisp, api.AddressFormatTaxii
	var seen []string
	client := &http.Client{Transport: through{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, strings.Join([]string{r.Method, r.URL.Host, user, pass, r.Header.Get("Key") + r.Header.Get("X-OTX-API-KEY") + r.Header.Get("X-RFToken") + r.Header.Get("X-Own"), r.Header.Get("Authorization")}, " "))
		switch {
		case r.URL.Host == "api.abuseipdb.com", r.URL.Host == "crowdsec.example", r.URL.Host == "own.example":
			fmt.Fprint(w, "192.0.2.1\n192.0.2.9\n")
		case r.URL.Host == "otx.alienvault.com" && r.URL.Query().Get("page") == "":
			fmt.Fprint(w, `{"results":[{"indicators":[{"indicator":"192.0.2.1","type":"IPv4"},{"indicator":"x.example","type":"domain"}]}],"next":"https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"}`)
		case r.URL.Host == "otx.alienvault.com":
			fmt.Fprint(w, `{"results":[{"indicators":[{"indicator":"192.0.2.9","type":"IPv4"}]}],"next":null}`)
		case r.URL.Host == "api.recordedfuture.com":
			fmt.Fprint(w, "\"Name\",\"Risk\",\"RiskString\",\"EvidenceDetails\"\n\"192.0.2.1\",\"99\",\"5/50\",\"{\"\"a\"\": \"\"b,\nc\"\"}\"\n\"192.0.2.5\",\"30\",\"\",\"\"\n\"192.0.2.9\",\"65\",\"\",\"\"\n")
		case r.URL.Host == "taxii.example" && r.URL.Path == "/c/1/objects/":
			w.Header().Set("Content-Type", taxiiType)
			if r.URL.Query().Get("next") == "" {
				fmt.Fprint(w, `{"more":true,"next":"two","objects":[{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1']"},{"type":"indicator","pattern":"[ipv4-addr:value = '192.0.2.2' AND file:name = 'x']"},{"type":"indicator","pattern":"[ipv4-addr:value = '192.0.2.3']","revoked":true},{"type":"indicator","pattern":"[ipv4-addr:value = '192.0.2.4']","valid_until":"2020-01-01T00:00:00Z"}]}`)
			} else {
				fmt.Fprint(w, `{"objects":[{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.9' OR ipv4-addr:value = '0.0.0.0/0']"}]}`)
			}
		case r.URL.Host == "misp.example" && r.URL.Path == "/attributes/restSearch" && strings.Contains(string(body), `"to_ids":true`):
			fmt.Fprint(w, "192.0.2.1\n192.0.2.9")
		case r.URL.Host == "away.example":
			http.Redirect(w, r, "https://thief.example/", http.StatusFound)
		case r.URL.Host == "wrong.example":
			w.WriteHeader(http.StatusForbidden)
		default:
			t.Errorf("asked %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	for name, x := range map[string]struct {
		feed   string
		format api.AddressFormat
		access Access
		want   string // the first request, or the error after an exclamation mark
	}{
		"abuseipdb":       {"abuseipdb", "", Access{Key: "k"}, "GET api.abuseipdb.com   k "},
		"crowdsec":        {"crowdsec", "", Access{URL: "https://crowdsec.example/content", Username: "u", Key: "k"}, "GET crowdsec.example u k  Basic dTpr"},
		"otx":             {"otx", "", Access{Key: "k"}, "GET otx.alienvault.com   k "},
		"recorded future": {"recorded-future", "", Access{Key: "k"}, "GET api.recordedfuture.com   k "},
		"taxii":           {"", taxii, Access{URL: "https://taxii.example/c/1/", Username: "u", Key: "k"}, "GET taxii.example u k  Basic dTpr"},
		"misp":            {"", misp, Access{URL: "https://misp.example", Key: "k"}, "POST misp.example    k"},
		"bearer":          {"", "", Access{URL: "https://own.example/list", Key: "k"}, "GET own.example    Bearer k"},
		"header":          {"", "", Access{URL: "https://own.example/list", Key: "k", Header: "X-Own"}, "GET own.example   k "},
		"another server":  {"", "", Access{URL: "https://away.example/?key=k", Key: "k"}, "!must not get the key"},
		"wrong key":       {"", "", Access{URL: "https://wrong.example/k", Key: "k"}, "!refused the key"},
	} {
		t.Run(name, func(t *testing.T) {
			seen = nil
			f, _ := Find(x.feed)
			got, err := Download(context.Background(), client, f, x.format, x.access)
			if text, bad := strings.CutPrefix(x.want, "!"); bad {
				if err == nil || !strings.Contains(err.Error(), text) || strings.Contains(err.Error(), "example") || len(seen) != 1 {
					t.Error(err, seen)
				}
				return
			}
			if err != nil || fmt.Sprint(got) != "[192.0.2.1 192.0.2.9]" || seen[0] != x.want {
				t.Errorf("%v, %v, %q", got, err, seen)
			}
		})
	}
}

func TestEverySourceSaysWhatItNeeds(t *testing.T) {
	var all []api.ThreatFeed
	for _, f := range All {
		all = append(all, f.ThreatFeed)
	}
	for _, s := range AllSignatures {
		all = append(all, s.ThreatFeed)
		if strings.Contains(s.url, "KEY") != (s.Needs != nil) || !strings.HasPrefix(s.Link("k"), "https://") || strings.Contains(s.Link("k"), "KEY") {
			t.Errorf("%s: %s", s.Name, s.Link("k"))
		}
	}
	for _, f := range all {
		if (f.Price != api.ThreatFeedPriceFree) != (f.Needs != nil && f.KeyPage != nil) || f.Terms == "" || f.Credit == "" || f.Description == "" || f.UpdateMinutes < 60 {
			t.Errorf("%+v", f)
		}
	}
}
