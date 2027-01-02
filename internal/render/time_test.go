package render

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func timeConfig() model.Config {
	return model.Config{System: api.System{Hostname: "fw"}, Ntp: api.Ntp{Servers: []string{"192.0.2.9"}, KeepServing: model.Ptr(true), Intercept: model.Ptr(true), Certificate: model.Ptr("time")},
		Interfaces: []api.Interface{{Name: "eth1", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.1.1/24", "2001:db8::1/64"}}},
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"eth1"}, Access: &[]api.ZoneAccess{api.ZoneAccessNtp}}},
		Dhcp:       []api.DhcpServer{{Interface: "eth1", Start: "192.168.1.100", End: "192.168.1.200"}},
		Dns:        api.Dns{Forwarders: []string{"9.9.9.9"}, EncryptedForwarders: &[]api.EncryptedForwarder{{Name: "dns.quad9.net", Addresses: &[]string{"9.9.9.9"}}}},
		TimeKeys:   &[]api.TimeKey{{Id: "7", Type: api.TimeKeyTypeSha256, Secret: model.Ptr("two words # 1")}},
		TimeSources: &[]api.TimeSource{
			{Name: "office", Type: api.TimeSourceTypeServer, Address: model.Ptr("192.0.2.1"), Key: model.Ptr("7"), Prefer: model.Ptr(true)},
			{Name: "nts", Type: api.TimeSourceTypeServer, Address: model.Ptr("time.example.com"), Nts: model.Ptr(true)},
			{Name: "old", Type: api.TimeSourceTypeServer, Address: model.Ptr("old.example.com"), Disabled: model.Ptr(true)},
			{Name: "roof", Type: api.TimeSourceTypeGps, Device: model.Ptr("/dev/ttyACM0")},
			{Name: "host", Type: api.TimeSourceTypeClock, Device: model.Ptr("/dev/ptp0")},
			{Name: "atom", Type: api.TimeSourceTypePulse, Device: model.Ptr("/dev/pps1")},
		}}
}

func TestTime(t *testing.T) {
	c := timeConfig()
	r := Render(c, objects.Contents{})
	TimeEncrypted(&r, c, []byte("pem"))
	s := r.Files[ChronyFile].Content
	contains(t, s, "server 192.0.2.1 iburst key 7 prefer\n", "server time.example.com iburst nts\n", "nocerttimecheck 1\n", "refclock SOCK /run/chrony/kvguard-roof.sock refid T02 ",
		"refclock SOCK /run/chrony/kvguard-roof-pulse.sock refid P02 ", "kvguard-host.sock refid T03 ", "kvguard-atom-pulse.sock refid P04 ", "local stratum 10\n", "allow all\n", "ntsservercert "+ChronyCertificate)
	for _, no := range []string{"old.example.com", "kvguard-host-pulse", "kvguard-atom.sock"} {
		if strings.Contains(s, no) {
			t.Errorf("%q is in\n%s", no, s)
		}
	}
	if k := r.Files[ChronyKeys]; k.Mode != 0o640 || k.Group == "" || !strings.Contains(k.Content, "7 SHA256 HEX:74776F20776F7264732023203") {
		t.Errorf("%+v", k)
	}
	contains(t, r.Files[DnsmasqFile].Content, "server=/time.example.com/9.9.9.9\n", "option:ntp-server,192.168.1.1\n", "option6:sntp-server,[::]\n")
	contains(t, r.Ruleset(nil), `iifname { "eth1" } tcp dport 4460 accept`, `iifname { "eth1" } fib daddr type unicast udp dport 123 redirect to :123`)

	// Nobody may ask, so nothing listens.
	c.Zones[0].Access = nil
	r = Render(c, objects.Contents{})
	TimeEncrypted(&r, c, []byte("pem"))
	s = r.Files[ChronyFile].Content
	contains(t, s, "\nport 0\n")
	if strings.Contains(s, "allow") || strings.Contains(s, "local") || strings.Contains(s, "ntsserver") || strings.Contains(r.Ruleset(nil), "dport 123 redirect") {
		t.Error("devices could still ask")
	}
}

// chrony itself checks the settings, where it is installed.
func TestTimeFile(t *testing.T) {
	if _, err := exec.LookPath("chronyd"); err != nil {
		t.Skip("chrony is not installed")
	}
	r := Render(timeConfig(), objects.Contents{})
	// AppArmor may forbid it to read a file elsewhere, so it gets the lines.
	args := []string{"-p"}
	for l := range strings.Lines(r.Files[ChronyFile].Content) {
		// Older versions than that of Debian 13 do not know this setting.
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "leapseclist ") {
			args = append(args, l)
		}
	}
	if out, err := exec.Command("chronyd", args...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
