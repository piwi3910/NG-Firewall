package auth

import (
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/passwd"
)

func TestTokensFromBeforeTheProductHadItsNameStayValid(t *testing.T) {
	old := "ngfw_abcdefghijklmnopqrstuvwxyz"
	a := start(t, api.Provider{Name: "company", Type: api.ProviderTypeOidc, Issuer: model.Ptr("https://login.example.com"), ClientId: model.Ptr("x"), ClientSecret: model.Ptr("y")}, func(c *model.Config) {
		c.Users[0].Tokens = &[]api.Token{{Name: "script", Hash: model.Ptr(passwd.Digest(old))}}
	})
	made, _, err := a.NewToken("admin", "new", nil, 0)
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
