package auth

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
)

func TestTokensFromBeforeTheProductHadItsNameStayValid(t *testing.T) {
	old := "ngfw_abcdefghijklmnopqrstuvwxyz"
	a := start(t, api.Provider{Name: "company", Type: api.ProviderTypeOidc, Issuer: model.Ptr("https://login.example.com"), ClientId: model.Ptr("x"), ClientSecret: model.Ptr("y")}, func(c *model.Config) {
		c.Users[0].Tokens = &[]api.Token{{Name: "script", Hash: model.Ptr(passwd.Digest(old))}}
	})
	made, err := a.NewToken("admin", api.Token{Name: "new"})
	if err != nil || !strings.HasPrefix(made, "kvguard_") {
		t.Fatal(made, err)
	}
	for token, name := range map[string]string{old: "script", made: "new"} {
		if c, ok := a.Lookup(token); !ok || c.Token != name {
			t.Error(name, "is not valid")
		}
	}
	if _, ok := a.Lookup(old + "x"); ok {
		t.Error("a token nobody made is valid")
	}
}
