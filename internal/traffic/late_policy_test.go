package traffic

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestAlertWaitsForThePolicyWhenTheProxyIsFirst(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := Conn{"tcp", "203.0.113.1", "192.168.1.10", 40000, 443}
	l.Decrypted(decrypt.Report{Source: c.Source, Dest: c.Dest, SourcePort: c.SrcPort, DestPort: c.DstPort, Inside: model.DecryptPortInside})
	inside := c
	inside.DstPort = model.DecryptPortInside
	e := api.Event{Kind: api.EventKindIps, Source: &c.Source}
	if l.explain(&e, inside) {
		t.Error("the alert does not wait, although nobody named the policy yet")
	}
	l.Own(c, "visitors", "allow", "wan0", "lan0", "")
	l.decide(c)
	if !l.explain(&e, inside) || model.Str(e.Policy) != "visitors" || model.Int(e.DestinationPort) != 443 {
		t.Errorf("policy %q, port %d", model.Str(e.Policy), model.Int(e.DestinationPort))
	}
}
