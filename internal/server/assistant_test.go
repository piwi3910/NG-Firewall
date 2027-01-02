package server

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/assistant"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestOnlyAdministratorsUseTheAssistant(t *testing.T) {
	s, net, local := newServer(t)
	m := assistant.New(t.TempDir())
	m.Attach(s.engine)
	s.UseAssistant(m)
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/assistant", ""}, {"GET", "/assistant/models", ""}, {"POST", "/assistant/check", ""}, {"POST", "/assistant/conversations", `{"text":"hi"}`},
		{"GET", "/assistant/conversations/x", ""}, {"POST", "/assistant/conversations/x", `{"text":"hi"}`}, {"DELETE", "/assistant/conversations/x", ""},
		{"POST", "/assistant/conversations/x/proposals/1/apply", `{}`},
	} {
		net.do(r.method, r.path, "", r.body, 401)
	}
	for _, op := range []string{"GetAssistant", "GetAssistantModels", "AskAssistant", "CheckWithAssistant", "GetConversation", "ContinueConversation", "DeleteConversation", "ApplyProposal"} {
		if needs[op] != model.Manage {
			t.Errorf("%s does not need an administrator", op)
		}
	}
	local.do("GET", "/assistant", "", "", 200)
	local.do("POST", "/assistant/conversations", "", `{"text":"hi"}`, 409) // it is off
	local.do("GET", "/assistant/models", "", "", 409)                      // no address
	local.do("GET", "/assistant/conversations/x", "", "", 404)
	local.do("POST", "/assistant/conversations/x/proposals/1/apply", "", `{"confirmMinutes":99}`, 422)
}

// An operator could otherwise send the key and the configuration elsewhere.
func TestOperatorsCannotChangeTheAssistant(t *testing.T) {
	a := model.Config{}
	b := model.Clone(a)
	b.Assistant = &api.Assistant{Url: model.Ptr("https://evil.example")}
	if !model.AccessChanged(model.Diff(a, b)) {
		t.Error("a change of the assistant counts as an ordinary change")
	}
}

func TestStatusForTheAssistant(t *testing.T) {
	s, _, _ := newServer(t)
	m := assistant.New(t.TempDir())
	s.UseAssistant(m)
	for _, name := range []string{"firewall", "interfaces", "objects", "leases", "certificates", "history", "audit", "address-plan"} {
		if v, err := m.Sources[name].Read(t.Context()); err != nil || v == nil {
			t.Errorf("%s: %v %v", name, v, err)
		}
	}
}
