package broker

import (
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestSignInWithABrowser(t *testing.T) {
	w := start(t)
	c := w.b.config()
	c.Portal = &api.Portal{Enabled: model.Ptr(true), HostName: model.Ptr("vpn.example.com")}
	w.b.config = func() model.Config { return c }
	google := auth.Login{User: "bob@example.com", Provider: "google"}

	// sign connects as somebody who only presses Enter. enter gets the code.
	sign := func(user string, enter func(code string)) ([]string, error) {
		var told []string
		n := 0
		conn, err := ssh.Dial("tcp", w.address, &ssh.ClientConfig{User: user, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Auth: []ssh.AuthMethod{
			ssh.KeyboardInteractive(func(_, text string, questions []string, _ []bool) ([]string, error) {
				told = append(append(told, text), questions...)
				if code := regexp.MustCompile("code: ([B-Z]{4}-[B-Z]{4})$").FindStringSubmatch(text); code != nil {
					enter(code[1])
				}
				if n++; n > 4 {
					return nil, ssh.ErrNoAuth
				}
				return make([]string, len(questions)), nil
			})}})
		if err == nil {
			_ = conn.Close()
		}
		return told, err
	}
	told, err := sign("bob@example.com", func(code string) {
		if _, err := w.b.Enter(auth.Login{User: "eve"}, "198.51.100.1", code, true); err == nil {
			t.Error("somebody else can use the code")
		}
		// The first time only tells where the program is.
		for _, confirm := range []bool{false, true} {
			if at, err := w.b.Enter(google, "198.51.100.1", strings.ToLower(strings.Replace(code, "-", " ", 1)), confirm); at != "127.0.0.1" || err != nil {
				t.Error(at, err)
			}
		}
		if _, err := w.b.Enter(google, "198.51.100.1", code, true); err == nil {
			t.Error("a code works twice")
		}
	})
	if err != nil || !strings.Contains(strings.Join(told, " "), "https://vpn.example.com/?ssh") {
		t.Error(err, told)
	}
	if told, err := sign("bob@example.com", func(code string) { _, _ = w.b.Enter(google, "", code, false) }); err == nil || !strings.Contains(strings.Join(told, " "), "was not entered") {
		t.Error("in without a confirmation", told)
	}
	w.b.mu.Lock()
	tickets := len(w.b.codes)
	w.b.mu.Unlock()
	if tickets != 1 {
		t.Error("codes that are left:", tickets)
	}
	for range maxWrong {
		_, _ = w.b.Enter(google, "", "x", false)
	}
	if _, err := w.b.Enter(google, "", "x", false); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Error("codes can be tried out", err)
	}

	// Who may not use the bastion does not get in this way.
	c.Groups = append(c.Groups, api.Group{Name: "partners", Access: &[]api.Access{api.AccessPortal}})
	carl := auth.Login{User: "carl@example.com", Provider: "google", Groups: []string{"partners"}}
	if _, err := sign("carl@example.com", func(code string) {
		if _, err := w.b.Enter(carl, "", code, true); err == nil {
			t.Error("carl may not use the bastion")
		}
	}); err == nil {
		t.Error("carl is in")
	}
	// Without the portal there is only a password.
	c.Portal = nil
	if told, _ := sign("bob@example.com", nil); len(told) < 2 || told[1] != "Password: " {
		t.Errorf("%q", told)
	}
}
