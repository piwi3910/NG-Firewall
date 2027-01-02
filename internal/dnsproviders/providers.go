// Package dnsproviders knows the DNS providers that can prove a domain, and what
// each one needs. The program kvguard-dnsproof has the code that talks to them.
package dnsproviders

import (
	_ "embed"
	"encoding/json"
	"slices"
	"sync"
)

// The list comes from the descriptions in lego. make generate writes it.
//
//go:embed providers.json
var list []byte

// Setting is something that a provider needs.
type Setting struct {
	Name     string `json:"name"`
	Env      string `json:"env"` // what the provider calls it
	Label    string `json:"label"`
	Help     string `json:"help"`
	Secret   bool   `json:"secret"`
	Required bool   `json:"required"`
	More     bool   `json:"more"` // rarely needed
	File     bool   `json:"file"` // the provider wants the path of a file with the value
}

// Provider is a DNS provider.
type Provider struct {
	Code    string `json:"code"`
	Lego    string `json:"lego"` // its name for kvguard-dnsproof, if that is another
	Name    string `json:"name"`
	URL     string `json:"url"`
	Popular bool   `json:"popular"`
	// Token is the only secret that the provider needs, if there is just one.
	Token *Setting `json:"token"`
	// State names a file in which the provider keeps something between requests.
	State    string    `json:"state"`
	Settings []Setting `json:"settings"`
}

// All returns the providers in the order of their names.
var All = sync.OnceValue(func() []Provider {
	var out []Provider
	if err := json.Unmarshal(list, &out); err != nil {
		panic(err) // a test reads it too
	}
	return out
})

// Find returns the provider with this code.
func Find(code string) (Provider, bool) {
	i := slices.IndexFunc(All(), func(p Provider) bool { return p.Code == code })
	if i < 0 {
		return Provider{}, false
	}
	return All()[i], true
}

// Setting returns the setting with this name.
func (p Provider) Setting(name string) (Setting, bool) {
	i := slices.IndexFunc(p.Settings, func(s Setting) bool { return s.Name == name })
	if i < 0 {
		return Setting{}, false
	}
	return p.Settings[i], true
}
