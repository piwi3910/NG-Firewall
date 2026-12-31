package decrypt

import (
	"bytes"
	"net"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/apps"
	"github.com/piwi3910/NG-Firewall/internal/ctmark"
)

func TestChoosesByApp(t *testing.T) {
	c := newChooser(Settings{Apps: []apps.App{{Name: "erp", Domains: []string{"erp.test"}}}, Policies: []Policy{
		{Label: 0, Name: "no-erp", Apps: []string{"erp"}, Action: api.PolicyActionDeny},
		{Label: 1, Name: "ssh", Apps: []string{"ssh", "file-sharing"}, Action: api.PolicyActionAllow},
		{Label: 9, Name: "rest", Action: api.PolicyActionAllow},
	}})
	all := ctmark.Marks{Labels: []byte{3, 2}}
	for _, x := range []struct {
		m         ctmark.Marks
		app, want string
	}{
		{all, "erp", "no-erp"}, {all, "ssh", "ssh"}, {all, "bittorrent", "ssh"}, {all, "web", "rest"},
		{ctmark.Marks{Labels: []byte{2, 2}}, "erp", "rest"}, {ctmark.Marks{Labels: []byte{3, 0}}, "web", ""},
	} {
		if p := choose(c, c.candidates(x.m), x.app); p.Name != x.want || x.want == "" && p.Action != api.PolicyActionDeny {
			t.Errorf("%s with %v: got %+v", x.app, x.m, p)
		}
	}
	if newChooser(Settings{}).catalog != nil {
		t.Error("looks for apps without a policy about them")
	}
}

func TestFindsAppInPieces(t *testing.T) {
	c := newChooser(Settings{Apps: []apps.App{}})
	if app, all := c.app(bytes.NewReader([]byte("H-2.0-x\r\n")), []byte("SS"), 443, true); app.App != "ssh" || string(all) != "SSH-2.0-x\r\n" {
		t.Errorf("got %v, %q", app, all)
	}
	if app, _ := c.app(bytes.NewReader(nil), []byte("SS"), 443, true); app.App != apps.Unknown {
		t.Errorf("got %v", app)
	}
	one, two := net.Pipe()
	defer one.Close()
	defer two.Close()
	if app, _ := c.app(one, []byte("SS"), 443, false); app.App != apps.Unknown {
		t.Errorf("got %v", app) // and it did not wait
	}
}
