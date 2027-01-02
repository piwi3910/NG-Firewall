package portal_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestSharedTerminal(t *testing.T) {
	w := start(t, nowhere)
	c, _ := w.e.Running()
	(*c.SshServers)[0].Users = &[]string{"anna", "bert"}
	c.Users = append(c.Users, api.User{Name: "carl", Password: c.Users[1].Password})
	(*c.PortalApps)[0].Users = &[]string{"anna", "carl"}
	w.use(c)
	anna, bert, carl := w.signIn("anna"), w.signIn("bert"), w.signIn("carl")
	open := func(path, token string) *websocket.Conn {
		t.Helper()
		c, err := w.dial(path, token, w.url)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	say := func(c *websocket.Conn, k websocket.MessageType, s string) {
		t.Helper()
		if err := c.Write(t.Context(), k, []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	type state struct {
		Shared struct {
			Key    string
			Type   bool
			Guests []string
		}
	}
	// told reads what the page of anna is told, until there are so many guests.
	told := func(c *websocket.Conn, guests int) state {
		t.Helper()
		for {
			k, b, err := c.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var s state
			if k == websocket.MessageText && json.Unmarshal(b, &s) == nil && len(s.Shared.Guests) == guests {
				return s
			}
		}
	}
	term := open("/api/ssh?name=web", anna)
	say(term, websocket.MessageText, `{"cols":90,"rows":30}`)
	say(term, websocket.MessageBinary, "before\n")
	w.until(term, "before")
	if why := w.ends(open("/api/join?key=", bert)); why != "This terminal is no longer shared" {
		t.Errorf("without a key: %q", why)
	}
	say(term, websocket.MessageText, `{"share":true}`)
	s := told(term, 0)
	if len(s.Shared.Key) < 26 || s.Shared.Type {
		t.Fatalf("%+v", s)
	}
	join := "/api/join?key=" + s.Shared.Key

	// A link is not enough for somebody who may not use the server.
	if why := w.ends(open(join, carl)); !strings.Contains(why, "no such app") {
		t.Errorf("carl: %q", why)
	}
	guest := open(join, bert)
	w.until(guest, `"cols":90`)
	w.until(guest, "before")
	if s := told(term, 1); s.Shared.Guests[0] != "bert" {
		t.Errorf("%+v", s)
	}
	say(guest, websocket.MessageBinary, "forbidden\n")
	time.Sleep(300 * time.Millisecond) // it goes another way than the next one
	say(term, websocket.MessageText, `{"share":true,"type":true}`)
	if s := told(term, 1); !s.Shared.Type || s.Shared.Key != strings.TrimPrefix(join, "/api/join?key=") {
		t.Errorf("%+v", s)
	}
	say(guest, websocket.MessageBinary, "allowed\n")
	got := ""
	for !strings.Contains(got, "allowed") {
		_, b, err := term.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got += string(b)
	}
	if strings.Contains(got, "forbidden") {
		t.Error("a guest types without being allowed to")
	}
	say(term, websocket.MessageText, `{"cols":100,"rows":40}`)
	w.until(guest, `"cols":100`)
	say(term, websocket.MessageText, `{"share":false}`)
	w.ends(guest)
	w.ends(open(join, bert))
	say(term, websocket.MessageBinary, "still here\n")
	w.until(term, "still here")

	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.Contains(w.record, "bert: Join a terminal on the SSL VPN portal: web, of anna true") {
		t.Errorf("record: %q", w.record)
	}
}
