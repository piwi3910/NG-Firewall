package guests

import (
	"context"
	"crypto/tls"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const macA, macB = "02:00:00:00:00:0a", "02:00:00:00:00:0b"

type world struct {
	*Manager
	nft   string
	cut   []netip.Addr
	known []identity.Entry
}

func config() model.Config {
	return model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}}},
		Zones:      []api.Zone{{Name: "guest", Interfaces: []string{"lan0"}}},
		Users:      []api.User{{Name: "ann"}, {Name: "bob"}},
		GuestAccess: &api.GuestAccess{
			Enabled: model.Ptr(true), Zones: &[]string{"guest"}, Methods: &[]api.GuestAccessMethods{"terms", "voucher", "user"},
			Users: &[]string{"ann"}, Title: model.Ptr("<Hotel>"), Terms: &[]string{"Be kind."},
		},
	}
}

func start(t *testing.T, dir string) *world {
	w := &world{Manager: New(dir)}
	w.Nft = func(_ context.Context, s string) error { w.nft = s; return nil }
	all := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("2001:db8::a"), netip.MustParseAddr("198.51.100.1")}
	w.Cut = func(_ context.Context, match func(netip.Addr) bool) error {
		for _, a := range all {
			if match(a) {
				w.cut = append(w.cut, a)
			}
		}
		return nil
	}
	w.Neighbours = func(context.Context) ([]Neighbour, error) {
		return []Neighbour{{all[0], "lan0", macA}, {all[1], "lan0", macB}, {all[2], "lan0", macA}, {all[3], "wan0", "02:00:00:00:00:0c"}}, nil
	}
	w.Check = func(_, name, password, code string) (auth.Login, error) {
		if password != "right" {
			return auth.Login{}, auth.ErrWrong
		}
		if code == "" {
			return auth.Login{}, auth.ErrCodeNeeded
		}
		return auth.Login{User: name}, nil
	}
	w.Certificate = func(string) *tls.Certificate { return nil }
	w.Known = func(es []identity.Entry) { w.known = es }
	w.Log = func(string, string) {}
	w.Running(config())
	if err := w.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return w
}

// ask sends a request as the device at from does.
func (w *world) ask(at int, from, method, target string, form url.Values) *http.Response {
	r := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = from
	out := httptest.NewRecorder()
	(&page{m: w.Manager, at: at}).serve(out, r)
	return out.Result()
}

const here = "http://192.0.2.1:28006"

func body(r *http.Response) string { b, _ := io.ReadAll(r.Body); return string(b) }

func TestPage(t *testing.T) {
	w := start(t, t.TempDir())
	const a = "192.0.2.10:1000"
	r := w.ask(0, a, "GET", "http://captive.example.com/x", nil)
	if r.StatusCode != 302 || r.Header.Get("Location") != here+"/" || r.Header.Get("Connection") != "close" {
		t.Error(r.StatusCode, r.Header)
	}
	if r := w.ask(0, a, "POST", "http://captive.example.com/x", nil); r.StatusCode != 511 {
		t.Error(r.StatusCode)
	}
	for _, other := range []string{"198.51.100.1:1000", "192.0.2.99:1000"} {
		if r := w.ask(0, other, "GET", here+"/", nil); r.StatusCode != 403 {
			t.Error(other, r.StatusCode)
		}
	}
	text := body(w.ask(0, a, "GET", here+"/", nil))
	for _, want := range []string{"&lt;Hotel&gt;", "Be kind.", "Accept and connect", "Voucher code", "not possible right now"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, `type="password"`) {
		t.Error("asks for a password without encryption")
	}
	if r := w.ask(0, a, "POST", here+"/", url.Values{"method": {"user"}, "user": {"ann"}, "password": {"right"}, "code": {"1"}}); r.StatusCode != 422 {
		t.Error("took a password without encryption")
	}
	captive := func() string { return body(w.ask(0, a, "GET", here+"/api", nil)) }
	if s := captive(); !strings.Contains(s, `"captive":true`) || !strings.Contains(s, here) {
		t.Error(s)
	}
	if r := w.ask(0, a, "POST", here+"/", url.Values{"method": {"terms"}}); r.StatusCode != 303 {
		t.Fatal(r.StatusCode, body(r))
	}
	if !strings.Contains(w.nft, macA+" timeout") || strings.Contains(w.nft, macB) {
		t.Error(w.nft)
	}
	if s := captive(); !strings.Contains(s, `"captive":false`) {
		t.Error(s)
	}
	if s := body(w.ask(0, a, "GET", here+"/", nil)); !strings.Contains(s, "another 24 hours") {
		t.Error(s)
	}
	if st := w.Status(); len(st.Devices) != 1 || !slices.Equal(st.Devices[0].Addresses, []string{"192.0.2.10", "2001:db8::a"}) {
		t.Error(st)
	}
	w.ask(0, a, "POST", here+"/leave", nil)
	if strings.Contains(w.nft, macA) || len(w.cut) != 2 || len(w.Status().Devices) != 0 {
		t.Error(w.nft, w.cut)
	}
}

func TestSecurePage(t *testing.T) {
	w := start(t, t.TempDir())
	pem, err := certs.SelfSigned("test", []string{"guest.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	pair, _ := tls.X509KeyPair(pem, pem)
	w.Certificate = func(string) *tls.Certificate { return &pair }
	c := config()
	c.Certificates = &[]api.Certificate{{Name: "page", Domains: []string{"guest.example.com"}}}
	c.GuestAccess.Certificate = model.Ptr("page")
	w.Running(c)
	const a, site = "192.0.2.10:1000", "https://guest.example.com:28007"
	if r := w.ask(0, a, "GET", here+"/", nil); r.Header.Get("Location") != site+"/" {
		t.Error(r.Header)
	}
	sign := func(user, password, code string) *http.Response {
		return w.ask(1, a, "POST", site+"/", url.Values{"method": {"user"}, "user": {user}, "password": {password}, "code": {code}})
	}
	if s := body(sign("ann", "wrong", "")); !strings.Contains(s, "not correct") {
		t.Error(s)
	}
	if s := body(sign("ann", "right", "")); !strings.Contains(s, `name="code"`) || strings.Contains(s, `role="alert"`) {
		t.Error(s)
	}
	if s := body(sign("bob", "right", "1")); !strings.Contains(s, "may not use") {
		t.Error(s)
	}
	if r := sign("ann", "right", "1"); r.StatusCode != 303 || len(w.known) != 2 || w.known[0].User != "ann" {
		t.Error(r.StatusCode, w.known)
	}
	// Someone who is no longer allowed is out at once.
	c.GuestAccess.Users = &[]string{"bob"}
	w.Running(c)
	_ = w.refresh(t.Context())
	if len(w.known) != 0 || len(w.cut) != 2 || strings.Contains(w.nft, macA) {
		t.Error(w.known, w.cut, w.nft)
	}
}

func TestVouchers(t *testing.T) {
	dir := t.TempDir()
	w := start(t, dir)
	vs, err := w.Add(Voucher{Hours: 2, Devices: 1, CreatedBy: "ann"}, 3, time.Hour)
	if err != nil || len(vs) != 3 || vs[0].Code == vs[1].Code {
		t.Fatal(vs, err)
	}
	use := func(from, code string) string {
		return body(w.ask(0, from, "POST", here+"/", url.Values{"method": {"voucher"}, "voucher": {code}}))
	}
	const a, b = "192.0.2.10:1", "192.0.2.11:1"
	if s := use(a, "AAAAA-AAAAA"); !strings.Contains(s, "not correct") {
		t.Error(s)
	}
	// People type it in their own way.
	typed := " " + strings.ToLower(strings.ReplaceAll(vs[0].Code, "-", " "))
	if s := use(a, typed); s != "" {
		t.Error(s)
	}
	if s := use(a, typed); s != "" {
		t.Error("the same device cannot return:", s)
	}
	if s := use(b, vs[0].Code); !strings.Contains(s, "in use") {
		t.Error(s)
	}
	// It is all there after a restart.
	w = start(t, dir)
	if !strings.Contains(w.nft, macA) {
		t.Error(w.nft)
	}
	r := render.Rendered{Guests: &[]render.SignedIn{}}
	w.Placed(config(), &r)
	if len(*r.Guests) != 1 {
		t.Error(r.Guests)
	}
	if d := w.Status().Devices[0]; time.Until(d.Until) > 2*time.Hour || *d.Voucher != last(vs[0].Code) {
		t.Error(d)
	}
	if err := w.Delete(vs[0].Code); err != nil {
		t.Fatal(err)
	}
	_ = w.refresh(t.Context())
	if strings.Contains(w.nft, macA) || len(w.Vouchers()) != 2 {
		t.Error(w.nft, w.Vouchers())
	}
	if w.Delete(vs[0].Code) != ErrNotFound {
		t.Error("deleted twice")
	}
	for range maxWrong {
		use(b, "AAAAA-AAAAA")
	}
	if s := use(b, vs[1].Code); !strings.Contains(s, "too many") && !strings.Contains(s, "Too many") {
		t.Error(s)
	}
}

func TestCluster(t *testing.T) {
	x, y := start(t, t.TempDir()), start(t, t.TempDir())
	vs, _ := x.Add(Voucher{Hours: 2, Devices: 2}, 1, time.Hour)
	y.Import(x.Export())
	if x.Digest() != y.Digest() || len(y.Vouchers()) != 1 {
		t.Fatal("not the same")
	}
	// Both let a device in with the same voucher before they hear of each other.
	form := url.Values{"method": {"voucher"}, "voucher": {vs[0].Code}}
	x.ask(0, "192.0.2.10:1", "POST", here+"/", form)
	y.ask(0, "192.0.2.11:1", "POST", here+"/", form)
	y.Import(x.Export())
	x.Import(y.Export())
	if x.Digest() != y.Digest() || len(x.Status().Devices) != 2 || x.Vouchers()[0].Used != 2 {
		t.Error(x.Export(), y.Export())
	}
	if err := x.End(t.Context(), macB); err != nil {
		t.Fatal(err)
	}
	x.Import(y.Export()) // older news change nothing
	y.Import(x.Export())
	_ = y.refresh(t.Context())
	if len(y.Status().Devices) != 1 || strings.Contains(y.nft, macB) {
		t.Error(y.nft)
	}
	if !maps.Equal(x.let, y.let) {
		t.Error(x.let, y.let)
	}
}
