package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestAiGateway(t *testing.T) {
	c := model.Config{
		Zones:     []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		AiGateway: &api.AiGateway{Enabled: model.Ptr(true), From: &[]string{"inside"}},
	}
	if rules := Ruleset(c, objects.Contents{}, nil); !strings.Contains(rules, `iifname { "lan0" } tcp dport 4000 accept`) {
		t.Error(rules)
	}
	if r := Render(c, objects.Contents{}); !strings.Contains(r.Files[AiGatewayFile].Content, "LISTEN=:4000\n") || !NeedsPlatform(c) {
		t.Error(r.Files[AiGatewayFile])
	}
	c.AiGateway.Enabled = nil
	if r := Render(c, objects.Contents{}); r.Files[AiGatewayFile].Content != "" || NeedsPlatform(c) || strings.Contains(Ruleset(c, objects.Contents{}, nil), "4000") {
		t.Error("something is left when it is off")
	}
}
