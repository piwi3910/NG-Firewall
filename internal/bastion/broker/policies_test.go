package broker

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestFollowPolicies(t *testing.T) {
	w := start(t)
	key := signer(t)
	port := target(t, "server password", signer(t))
	w.commit(func(c *model.Config) {
		c.Users = append(c.Users, api.User{Name: "ann", SshKeys: &[]api.SshKey{{Name: "laptop", Key: authorized(key)}}})
		c.SshServers = &[]api.SshServer{{Name: "nas", Address: "localhost", Port: &port, Users: &[]string{"ann"}, Login: model.Ptr("root"), Password: model.Ptr("server password"), FollowPolicies: model.Ptr(true)}}
	})
	open := func() string {
		t.Helper()
		c, _, err := w.dial("ann+nas", key)
		if err != nil {
			t.Fatal(err)
		}
		return shell(t, c)
	}
	// Nobody can ask the policies.
	if out := open(); !strings.Contains(out, "o policy lets you reach") {
		t.Errorf("got %q", out)
	}
	may := false
	w.b.MayReach = func(user string, _ []string, from netip.Addr, to netip.AddrPort) (bool, error) {
		if user != "ann" || from.String() != "127.0.0.1" || to.Addr().String() != "127.0.0.1" || int(to.Port()) != port {
			t.Error("asked about", user, from, to)
		}
		return may, nil
	}
	if out := open(); !strings.Contains(out, "o policy lets you reach") {
		t.Errorf("got %q", out)
	}
	ann, s := auth.Login{User: "ann"}, model.SSHServers(w.b.config())[0]
	if w.b.MayWatch(ann, "127.0.0.1", s) == nil {
		t.Error("a shared terminal is a way around the policies")
	}
	may = true
	if out := open(); out != "hello" {
		t.Errorf("got %q", out)
	}
	if err := w.b.MayWatch(ann, "127.0.0.1", s); err != nil {
		t.Error(err)
	}
	// There is no policy for an address of the other kind.
	s.Address = "127.0.0.1" // localhost can have an IPv6 address too
	if w.b.MayWatch(ann, "2001:db8::1", s) == nil {
		t.Error("allowed from IPv6 to a server with IPv4 only")
	}
}

// shell runs a command that repeats its input, and returns everything it says.
func shell(t *testing.T, c *ssh.Client) string {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		return err.Error()
	}
	defer s.Close()
	s.Stdin = strings.NewReader("hello")
	out, err := s.CombinedOutput("echo")
	if len(out) == 0 && err != nil {
		return err.Error()
	}
	return string(out)
}
