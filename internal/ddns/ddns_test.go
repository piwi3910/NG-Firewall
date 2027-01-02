package ddns

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func updater(t *testing.T, addrs ...string) *Updater {
	u := New(filepath.Join(t.TempDir(), "ddns.json"))
	u.addresses = func(string) (out []netip.Addr, _ error) {
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	return u
}

func TestOnlyPublicAddresses(t *testing.T) {
	d := api.DynamicDns{Interface: "dsl", Ipv6: model.Ptr(true)}
	got, err := pick(d, []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fd00::1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("203.0.113.9")})
	if err != nil || fmt.Sprint(got) != "[203.0.113.9 2001:db8::1]" {
		t.Errorf("%v %v", got, err)
	}
	for _, a := range []string{"100.64.3.4", "192.168.1.2", "10.0.0.1"} {
		if _, err := pick(d, []netip.Addr{netip.MustParseAddr(a)}); err == nil {
			t.Errorf("%s would be published", a)
		}
	}
}

func TestAddressOfADevice(t *testing.T) {
	d := api.DynamicDns{Interface: "lan0", HostPart: model.Ptr("::10")}
	got, err := pick(d, []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8:5::1")})
	if err != nil || fmt.Sprint(got) != "[2001:db8:5::10]" {
		t.Errorf("%v %v", got, err)
	}
	if got, err := pick(d, []netip.Addr{netip.MustParseAddr("192.168.1.1")}); err == nil {
		t.Errorf("%v would be published", got)
	}
}

// to sends every request to s, whatever its address.
func to(s *httptest.Server) *http.Client {
	return &http.Client{Transport: redirect(strings.TrimPrefix(s.URL, "http://"))}
}

type redirect string

func (h redirect) RoundTrip(r *http.Request) (*http.Response, error) {
	c := r.Clone(r.Context())
	c.Host = r.URL.Host
	c.URL.Scheme, c.URL.Host = "http", string(h)
	return http.DefaultTransport.RoundTrip(c)
}

func TestCloudflare(t *testing.T) {
	content, calls := "203.0.113.1", 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer secret" {
			fmt.Fprint(w, `{"success":false,"errors":[{"message":"Invalid token"}]}`)
			return
		}
		switch {
		case r.URL.Path == "/client/v4/zones" && r.URL.Query().Get("name") == "example.com":
			fmt.Fprint(w, `{"success":true,"result":[{"id":"z1"}]}`)
		case r.Method == "PATCH" && r.URL.Path == "/client/v4/zones/z1/dns_records/r1":
			var b struct{ Content string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			content = b.Content
			fmt.Fprint(w, `{"success":true,"result":{}}`)
		case r.URL.Path == "/client/v4/zones/z1/dns_records" && r.URL.Query().Get("type") == "A":
			fmt.Fprintf(w, `{"success":true,"result":[{"id":"r1","content":%q}]}`, content)
		default:
			fmt.Fprint(w, `{"success":true,"result":[]}`)
		}
	}))
	defer s.Close()
	u := updater(t, "203.0.113.9")
	u.client = to(s)
	d := api.DynamicDns{Hostname: "home.example.com", Interface: "dsl", Provider: "cloudflare", Password: model.Ptr("secret")}
	c := model.Config{DynamicDns: &[]api.DynamicDns{d}}
	if !u.due(d, nil) {
		t.Fatal("a new name is not due")
	}
	u.update(context.Background(), d, nil)
	if st := u.Status(c)[0]; content != "203.0.113.9" || st.Error != nil || st.Addresses[0] != "203.0.113.9" {
		t.Fatalf("%s %+v", content, st)
	}
	if u.due(d, nil) {
		t.Error("due again without a change")
	}
	// The next start knows what was published.
	v := New(u.path)
	v.addresses = u.addresses
	if v.due(d, nil) {
		t.Error("due again after a restart")
	}
	v.addresses = updater(t, "203.0.113.10").addresses
	if !v.due(d, nil) {
		t.Error("not due after the address changed")
	}
	d.Password = model.Ptr("wrong")
	if !v.due(d, nil) {
		t.Error("not due after the settings changed")
	}
	v.client = to(s)
	v.update(context.Background(), d, nil)
	if e := model.Str(v.Status(c)[0].Error); !strings.Contains(e, "Invalid token") {
		t.Errorf("error: %q", e)
	}
	if v.due(d, nil) {
		t.Error("tries again at once after a failure")
	}
}

func TestDyndnsAndURL(t *testing.T) {
	answer, seen := "good 203.0.113.9", ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		seen = r.URL.String() + " " + user + ":" + pass
		_, _ = io.WriteString(w, answer)
	}))
	defer s.Close()
	u := updater(t)
	u.client = s.Client()
	ips := []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	d := api.DynamicDns{Hostname: "h.example.com", Provider: "dyndns2", Server: model.Ptr(strings.TrimPrefix(s.URL, "https://")), Username: model.Ptr("me"), Password: model.Ptr("pw")}
	if err := u.publish(context.Background(), d, nil, ips); err != nil || seen != "/nic/update?hostname=h.example.com&myip=203.0.113.9 me:pw" {
		t.Errorf("%v, %s", err, seen)
	}
	answer = "badauth"
	if err := u.publish(context.Background(), d, nil, ips); err == nil {
		t.Error("badauth counts as success")
	}
	d = api.DynamicDns{Hostname: "h", Provider: "url", Url: model.Ptr(s.URL + "/u?token={password}&ip={ip}"), Password: model.Ptr("a&b")}
	answer = "OK"
	if err := u.publish(context.Background(), d, nil, ips); err != nil || !strings.HasPrefix(seen, "/u?token=a%26b&ip=203.0.113.9") {
		t.Errorf("%v, %s", err, seen)
	}
	answer = "KO"
	if err := u.publish(context.Background(), d, nil, ips); err == nil {
		t.Error("KO counts as success")
	}
	s.Close()
	if err := u.publish(context.Background(), d, nil, ips); err == nil || strings.Contains(err.Error(), "a%26b") {
		t.Errorf("the error shows the password: %v", err)
	}
}
