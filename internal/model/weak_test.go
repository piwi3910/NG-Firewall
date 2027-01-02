package model

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

func weakIDs(c Config) []string {
	out := []string{}
	for _, w := range WeakEncryption(c) {
		out = append(out, w.ID())
	}
	return out
}

func TestWeakRules(t *testing.T) {
	docs, err := os.ReadFile("../../docs/encryption.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range WeakRules {
		n := schema.Root.At(r.Setting)
		if n == nil {
			t.Errorf("there is no setting %s", r.Setting)
			continue
		}
		for _, v := range r.Values {
			if len(n.Enum) > 0 && v != "" && !slices.Contains(n.Enum, v) {
				t.Errorf("%s has no value %q", r.Setting, v)
			}
			if d, ok := n.Default.(string); ok && d != "" && d == v {
				t.Errorf("the default of %s is weak", r.Setting)
			}
		}
		owner := schema.Root.At(listIn(r.Setting))
		if owner.Kind != schema.Collection {
			owner = schema.Root.At(strings.Split(r.Setting, ".")[0])
		}
		for key := range r.When {
			if owner.At(key) == nil {
				t.Errorf("%s: there is no setting %s next to it", r.Setting, key)
			}
		}
		if r.Note && r.Importance != api.ImportanceLow {
			t.Errorf("%s is a note, so it must be of low importance", r.Setting)
		}
		if r.What == "" || r.Says == "" || r.Better == "" || !r.Importance.Valid() {
			t.Errorf("%s is not complete", r.Setting)
		}
		if !strings.Contains(string(docs), "`"+r.Setting+"`") {
			t.Errorf("docs/encryption.md lacks %s", r.Setting)
		}
	}
}

func TestWeakEncryption(t *testing.T) {
	c := Config{
		Interfaces: []api.Interface{
			{Name: "gre0", Type: api.InterfaceTypeGre, Tunnel: &api.Tunnel{Remote: Ptr("198.51.100.9")}},
			{Name: "gre1", Type: api.InterfaceTypeGre, Tunnel: &api.Tunnel{Remote: Ptr("10.0.0.9")}},
			{Name: "gre2", Type: api.InterfaceTypeGre, Tunnel: &api.Tunnel{Remote: Ptr("far")}},
			{Name: "six0", Type: api.InterfaceTypeSit, Tunnel: &api.Tunnel{Remote: Ptr("198.51.100.9")}},
			{Name: "users0", Type: api.InterfaceTypeIpsec, Ipsec: &api.IpsecSettings{Role: Ptr(api.IpsecSettingsRoleUsers)}},
			{Name: "users1", Type: api.InterfaceTypeIpsec, Ipsec: &api.IpsecSettings{Role: Ptr(api.IpsecSettingsRoleUsers), Encryption: Ptr(api.IpsecSettingsEncryptionModern)}},
			{Name: "site0", Type: api.InterfaceTypeIpsec, Ipsec: &api.IpsecSettings{}},
			{Name: "site1", Type: api.InterfaceTypeIpsec, Ipsec: &api.IpsecSettings{Encryption: Ptr(api.IpsecSettingsEncryptionCompatible)}},
			{Name: "ovpn0", Type: api.InterfaceTypeOpenvpn, Openvpn: &api.OpenvpnSettings{Ciphers: &[]api.OpenvpnSettingsCiphers{"aes-256-gcm", "aes-128-cbc"}}},
		},
		Addresses: []api.Address{{Name: "far", Type: api.AddressTypeStatic, Values: &[]string{"branch.example.com"}}},
		Backups: &[]api.BackupPlace{
			{Name: "nas", Type: api.BackupPlaceTypeFtp},
			{Name: "old", Type: api.BackupPlaceTypeFtp, Disabled: Ptr(true)},
			{Name: "share", Type: api.BackupPlaceTypeSmb},
			{Name: "sealed", Type: api.BackupPlaceTypeSmb, Encrypt: Ptr(api.BackupPlaceEncrypt("everything"))},
			{Name: "safe", Type: api.BackupPlaceTypeSftp},
		},
		Ups:       &api.Ups{Connection: Ptr(api.UpsConnectionUsb), SnmpVersion: Ptr(api.UpsSnmpVersionV1)},
		Telemetry: &api.Telemetry{Snmp: &api.Snmp{Community: Ptr("public")}},
	}
	want := []string{"interfaces.tunnel.remote.gre0", "interfaces.tunnel.remote.gre2", "interfaces.ipsec.encryption.site1", "interfaces.ipsec.encryption.users0", "interfaces.openvpn.ciphers.ovpn0", "backups.type.nas", "backups.type.share"}
	if got := weakIDs(c); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	c.Telemetry.Snmp.Enabled = Ptr(true)
	c.Ups.Connection = Ptr(api.UpsConnectionSnmp)
	if got := weakIDs(c); !slices.Contains(got, "telemetry.snmp.community") || !slices.Contains(got, "ups.snmpVersion") {
		t.Error(got)
	}
	w := WeakEncryption(c)
	if i := slices.IndexFunc(w, func(w Weakness) bool { return w.Entry == "nas" }); !slices.Equal(w[i].Path, []string{"backups", "nas", "type"}) || w[i].Title() != "Backup destination nas: FTP sends the password and the copies in cleartext" {
		t.Error(w[i].Path, w[i].Title())
	}
}

func TestPlainServers(t *testing.T) {
	pool := func(name, address string) api.ServerPool {
		return api.ServerPool{Name: name, Servers: []api.PublishedServer{{Name: "s1", Address: address, Port: 80}}}
	}
	send := func(name, pool string, mode *api.SendToMode) api.Policy {
		return api.Policy{Name: name, SendTo: &api.SendTo{Pool: &pool, Mode: mode}}
	}
	off := pool("off", "203.0.113.5")
	off.Servers[0].Disabled = Ptr(true)
	box := pool("box", "")
	box.Servers, box.Kubernetes = nil, &api.KubernetesBackend{Container: Ptr("shop")}
	c := Config{
		ServerPools: &[]api.ServerPool{pool("near", "192.168.1.5"), pool("far", "203.0.113.5"), pool("sni", "203.0.113.5"), pool("db", "203.0.113.5"), pool("route", "192.168.1.6"), pool("unused", "203.0.113.5"), pool("set", "192.168.1.7"), off, box},
		Policies:    []api.Policy{send("a", "near", Ptr(api.SendToModeHttp)), send("b", "db", nil), send("c", "off", Ptr(api.SendToModeTls)), send("d", "box", Ptr(api.SendToModeHttp))},
		RuleSets:    &[]api.RuleSet{{Name: "r", Policies: []api.Policy{send("e", "set", Ptr(api.SendToModeHttps))}}},
		ReverseProxies: &[]api.ReverseProxy{
			{Name: "site", Pool: "far", Routes: &[]api.ProxyRoute{{Name: "x", Pool: Ptr("route")}}},
			{Name: "through", Pool: "sni", Mode: Ptr(api.ReverseProxyModeTlsPassthrough)},
		},
	}
	got := map[string]api.Importance{}
	for _, w := range WeakEncryption(c) {
		if w.Setting == "serverPools.serverTls" {
			got[w.Entry] = w.Importance
		}
	}
	want := map[string]api.Importance{"near": "low", "far": "medium", "route": "low", "set": "low", "off": "low"}
	if !maps.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestPublicHosts(t *testing.T) {
	for host, want := range map[string]bool{
		"8.8.8.8": true, "8.8.8.8:53": true, "[2001:4860:4860::8888]:53": true, "192.168.1.5": false, "fd00::1": false, "127.0.0.1": false, "100.64.0.1": false,
		"nas": false, "nas:21": false, "nas.home.arpa": false, "example.com": true, "example.com.:443": true, "": false,
	} {
		if got := weakValue(nil, host, "public"); got != want {
			t.Errorf("%q is public: %v", host, got)
		}
	}
	if weakValue(nil, "http://192.168.1.20:11434/v1", "http-public") || !weakValue(nil, "HTTP://ai.example.com/v1", "http-public") || weakValue(nil, "https://ai.example.com", "http-public") {
		t.Error("web addresses")
	}
}

func TestWeakRemoteDesktop(t *testing.T) {
	c := Config{PortalApps: &[]api.PortalApp{
		{Name: "windows", Address: "192.168.1.21", Kind: Ptr(api.PortalAppKindRdp)},
		{Name: "linux", Address: "192.168.1.22", Kind: Ptr(api.PortalAppKindRdp), WithoutNla: Ptr(true)},
		{Name: "screen", Address: "192.168.1.23", Kind: Ptr(api.PortalAppKindVnc)},
		{Name: "far", Address: "198.51.100.7", Kind: Ptr(api.PortalAppKindVnc)},
	}}
	got := map[string]string{}
	for _, w := range WeakEncryption(c) {
		got[w.Entry] = w.Setting + " " + string(w.Importance)
	}
	want := map[string]string{"linux": "portalApps.withoutNla medium", "screen": "portalApps.kind low", "far": "portalApps.kind medium"}
	if !maps.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}
