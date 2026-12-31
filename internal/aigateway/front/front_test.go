package front

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// The same example is in the documentation of Fast LLM Proxy.
func TestSign(t *testing.T) {
	s := Sign("secret", json.RawMessage(`{"exp":1100,"principal":"kids"}`))
	if !strings.HasSuffix(s, ".c018d8286addc70d3deccf591d6b01b522af3de644dadf2701ce9e675e8cfb83") {
		t.Error(s)
	}
}

func TestFront(t *testing.T) {
	var got http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	f := New(u)
	ask := func(from, path string, headers ...string) int {
		got = nil
		r := httptest.NewRequest("POST", path, strings.NewReader("{}"))
		r.RemoteAddr = from
		for i := 0; i < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		return w.Code
	}
	if c := ask("192.0.2.1:9", "/v1/messages"); c != 503 {
		t.Error("it answers before it knows who is who:", c)
	}
	if err := f.Set(State{Secret: "s", Profiles: []Profile{{Name: "kids", Ranges: []string{"192.0.2.1-192.0.2.9"}}, {Name: "six", Ranges: []string{"2001:db8::-2001:db8::ff"}}},
		Names: map[string]string{"192.0.2.1": "kim"}}); err != nil {
		t.Fatal(err)
	}
	caller := func() (c struct{ Principal, Subject string }) {
		p := strings.Split(got.Get(CallerHeader), ".")
		if len(p) == 3 {
			b, _ := hex.DecodeString(p[1])
			_ = json.Unmarshal(b, &c)
		}
		return c
	}
	c := ask("[::ffff:192.0.2.1]:9", "/v1/messages", "X-Api-Key", "mine", "Authorization", "Bearer mine", "X-Fastllm-Admin", "forged", "X-Fastllm-Caller", "forged", "Cookie", "a=b", "Anthropic-Version", "1")
	if x := caller(); c != 200 || x.Principal != "kids" || x.Subject != "kim" {
		t.Error(c, x)
	}
	if got.Get("X-Api-Key")+got.Get("Authorization")+got.Get(AdminHeader)+got.Get("Cookie") != "" || got.Get("Anthropic-Version") != "1" {
		t.Error("wrong headers went on:", got)
	}
	if c := ask("[2001:db8::7]:9", "/v1/messages"); c != 200 || caller().Principal != "six" || caller().Subject != "2001:db8::7" {
		t.Error(c, caller())
	}
	for name, code := range map[string]int{
		"nobody":     ask("192.0.2.10:9", "/v1/messages"),
		"page":       ask("192.0.2.1:9", "/v1/messages", "Origin", "https://example.com"),
		"hidden":     ask("192.0.2.1:9", "/v1/messages", "Origin", "null"),
		"get by img": ask("192.0.2.1:9", "/v1/models", "Sec-Fetch-Site", "cross-site"),
	} {
		if code != 403 || got != nil {
			t.Error(name, code)
		}
	}
	for _, p := range []string{"/metrics", "/v1/../metrics", "/v1/%2e%2e/metrics", "/v1//x", "/"} {
		if c := ask("192.0.2.1:9", p); c != 404 || got != nil {
			t.Error(p, c)
		}
	}
	if c := ask("192.0.2.1:9", "/v1/responses", "Upgrade", "websocket"); c != 501 {
		t.Error("websocket", c)
	}
	if f.Set(State{}) == nil {
		t.Error("it takes a state without a secret")
	}
}

func TestMaskedRequests(t *testing.T) {
	got, length := "", int64(0)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, length = string(b), r.ContentLength
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	f := New(u)
	if err := f.Set(State{Secret: "s", Profiles: []Profile{{Name: "careful", Any: true, Mask: []string{Emails}}}}); err != nil {
		t.Fatal(err)
	}
	ask := func(body, kind, encoding string) int {
		got = ""
		r := httptest.NewRequest("POST", "/v1/messages", strings.NewReader(body))
		r.RemoteAddr = "192.0.2.1:9"
		r.Header.Set("Content-Type", kind)
		r.Header.Set("Content-Encoding", encoding)
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		return w.Code
	}
	if c := ask(`{"a":"ann@example.com"}`, "application/json; charset=utf-8", ""); c != 200 || got != `{"a":"[email 1]"}` || length != int64(len(got)) {
		t.Error(c, got, length)
	}
	for _, x := range [][4]string{{`{"a":"x"}`, "application/json", "gzip", "415"}, {"a", "multipart/form-data", "", "415"}, {`{"a"`, "application/json", "", "400"},
		{`"` + strings.Repeat("a", largest) + `"`, "application/json", "", "413"}} {
		if c := ask(x[0], x[1], x[2]); strconv.Itoa(c) != x[3] || got != "" {
			t.Error(x[1:], c)
		}
	}
	r := httptest.NewRequest("GET", "/v1/models", nil)
	r.RemoteAddr = "192.0.2.1:9"
	w := httptest.NewRecorder()
	if f.ServeHTTP(w, r); w.Code != 200 {
		t.Error("a request without a body:", w.Code)
	}
}
