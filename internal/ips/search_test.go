package ips

import (
	"os"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestSearch(t *testing.T) {
	m := New(t.TempDir(), t.TempDir())
	src := api.IpsSource{Name: "own", Url: "https://rules.example/own.rules"}
	m.settings = api.Ips{Sources: &[]api.IpsSource{src}, BlockSeverity: model.Ptr(api.IpsBlockSeverity("major")), Exceptions: &[]api.IpsException{{Signature: "3", Action: api.IpsExceptionActionIgnore}}}
	m.modes = []api.IpsMode{api.IpsModeBlock}
	m.sources["own"] = &download{URL: src.Url, Updated: model.Ptr(time.Now())}
	rules := `alert dns any any -> any any (msg:"Evil \"name\""; dns.query; content:"evil.example"; priority:1; sid:1;)
alert dns any any -> any any (msg:"Other"; content:"notevil.example"; sid:2;)
alert dns any any -> any any (msg:"Ignored"; content:"www.evil.example"; sid:3;)
alert dns any any -> any any (msg:"Longer"; content:"evil.example.net"; sid:4;)
#alert dns any any -> any any (msg:"Off"; content:"evil.example"; sid:5;)
`
	if err := os.WriteFile(m.path("source-own"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	l, n, err := m.Search("evil.example")
	if err != nil || n != 1 || len(l) != 2 || l[0].Signature != "1" || l[0].Title != `Evil "name"` || l[0].Action != api.ThreatMatchActionBlock || l[1].Signature != "3" || l[1].Action != "" {
		t.Errorf("%+v %d %v", l, n, err)
	}
}
