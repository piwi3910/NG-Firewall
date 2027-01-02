package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// remoteConfig has two servers elsewhere, a sign-in service and a Wi-Fi network that follow the default.
func remoteConfig() Config {
	return Config{
		Interfaces: []api.Interface{{Name: "wlan0", Type: api.InterfaceTypeWifi, Wifi: &api.WifiSettings{Role: Ptr(api.WifiSettingsRoleAccessPoint), Security: Ptr(api.WifiSettingsSecurityAccounts)}}},
		Radius:     &api.Radius{Use: Ptr(api.RadiusUseRemote), Servers: &[]string{"two", "one"}},
		RadiusServers: &[]api.RadiusServer{{Name: "one", Address: "192.0.2.1", Secret: Ptr("s1")},
			{Name: "two", Address: "192.0.2.2", Secret: Ptr("s2")}},
		SignIn: api.SignIn{Providers: &[]api.Provider{{Name: "office", Type: api.ProviderTypeRadius}}},
	}
}

func TestRemoteRadius(t *testing.T) {
	about := func(c Config) (out []string) {
		for _, p := range Validate(c) {
			s := strings.Join(p.Path, ".")
			if strings.Contains(strings.ToLower(s), "radius") || strings.HasPrefix(s, "signIn.providers") || s == "interfaces.wlan0.wifi.security" {
				out = append(out, s)
			}
		}
		return out
	}
	if got := about(remoteConfig()); len(got) > 0 {
		t.Error(got)
	}
	server := func(c *Config) *api.RadiusServer { return &(*c.RadiusServers)[0] }
	provider := func(c *Config) *api.Provider { return &(*c.SignIn.Providers)[0] }
	for name, x := range map[string]struct {
		change func(*Config)
		want   []string
	}{
		"no secret":       {func(c *Config) { server(c).Secret = nil }, []string{"radiusServers.one.secret"}},
		"space in secret": {func(c *Config) { server(c).Secret = Ptr("two words") }, []string{"radiusServers.one.secret"}},
		"address":         {func(c *Config) { server(c).Address = "a b" }, []string{"radiusServers.one.address", "interfaces.wlan0.wifi.radiusServers"}},
		"port":            {func(c *Config) { server(c).Port = Ptr(0) }, []string{"radiusServers.one.port"}},
		"timeout":         {func(c *Config) { server(c).TimeoutSeconds = Ptr(60) }, []string{"radiusServers.one.timeoutSeconds"}},
		"name for wifi":   {func(c *Config) { server(c).Address = "radius.example.com" }, []string{"interfaces.wlan0.wifi.radiusServers"}},
		"tls for wifi":    {func(c *Config) { server(c).Transport = Ptr(api.RadiusServerTransportTls) }, []string{"interfaces.wlan0.wifi.radiusServers"}},
		"unknown server":  {func(c *Config) { c.Radius.Servers = &[]string{"one", "three"} }, []string{"radius.servers"}},
		"one is off":      {func(c *Config) { server(c).Disabled = Ptr(true) }, nil},
		"both are off":    {func(c *Config) { server(c).Disabled = Ptr(true); (*c.RadiusServers)[1].Disabled = Ptr(true) }, []string{"radius.servers", "signIn.providers.office.radiusServers", "interfaces.wlan0.wifi.radiusServers"}},
		"built-in again":  {func(c *Config) { c.Radius.Use = nil }, []string{"signIn.providers.office.radiusServers"}},
		"own for sign-in": {func(c *Config) { c.Radius.Use = nil; provider(c).RadiusServers = &[]string{"one"} }, nil},
		"own address": {func(c *Config) {
			c.Radius.Use = nil
			provider(c).Server, provider(c).Secret = Ptr("192.0.2.9"), Ptr("x")
		}, nil},
		"both": {func(c *Config) {
			provider(c).RadiusServers = &[]string{"one"}
			provider(c).Server, provider(c).Secret = Ptr("192.0.2.9"), Ptr("x")
		}, []string{"signIn.providers.office.radiusServers"}},
		"wifi built-in": {func(c *Config) { c.Interfaces[0].Wifi.Radius = Ptr(api.WifiSettingsRadiusBuiltIn) }, nil},
		"wifi, but off": {func(c *Config) {
			c.Interfaces[0].Wifi.Radius, c.Radius.Enabled = Ptr(api.WifiSettingsRadiusBuiltIn), Ptr(false)
		}, []string{"interfaces.wlan0.wifi.security"}},
	} {
		c := remoteConfig()
		x.change(&c)
		got := about(c)
		slices.Sort(got)
		slices.Sort(x.want)
		if !slices.Equal(got, x.want) {
			t.Errorf("%s: got %v, want %v", name, got, x.want)
		}
	}
}

// The built-in server is the default, and runs by itself only for a Wi-Fi network that uses it.
func TestRadiusOn(t *testing.T) {
	c := remoteConfig()
	if RadiusOn(c) {
		t.Error("it runs although all use servers elsewhere")
	}
	if s, remote := WifiRemote(c, c.Interfaces[0]); !remote || len(s) != 2 || s[0].Name != "two" {
		t.Errorf("not in the order of the setting: %v", s)
	}
	c.Radius = nil
	if !RadiusOn(c) || !WifiAccounts(c) {
		t.Error("it does not run for the Wi-Fi network")
	}
	c.Interfaces = nil
	if RadiusOn(c) {
		t.Error("it runs for nobody")
	}
}

// Whoever chooses the servers for sign-in decides who gets in.
func TestRadiusAccess(t *testing.T) {
	for want, change := range map[bool]func(*Config){
		true:  func(c *Config) { c.Radius.Servers = &[]string{"one"} },
		false: func(c *Config) { c.Radius.Enabled = Ptr(true); c.Radius.From = &[]string{"inside"} },
	} {
		c := remoteConfig()
		change(&c)
		if got := AccessChanged(Diff(remoteConfig(), c)); got != want {
			t.Errorf("got %v, want %v", got, want)
		}
	}
	c := remoteConfig()
	(*c.RadiusServers)[0].Address = "192.0.2.66"
	if !AccessChanged(Diff(remoteConfig(), c)) {
		t.Error("another address for a server changes nothing")
	}
}

func TestWeakRadius(t *testing.T) {
	tls := api.RadiusServerTransport("tls")
	c := Config{
		RadiusServers: &[]api.RadiusServer{{Name: "near", Address: "192.168.1.10"}, {Name: "far", Address: "198.51.100.9"}, {Name: "sealed", Address: "198.51.100.10", Transport: &tls}},
		SignIn:        api.SignIn{Providers: &[]api.Provider{{Name: "shared", Type: "radius"}, {Name: "own", Type: "radius", Server: Ptr("192.168.1.10")}}},
	}
	want := []string{"signIn.providers.type.own", "radiusServers.address.far", "radiusServers.transport.near", "radiusServers.transport.far"}
	if got := weakIDs(c); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
