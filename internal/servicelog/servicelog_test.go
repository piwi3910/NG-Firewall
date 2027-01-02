package servicelog

import (
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

func TestMessages(t *testing.T) {
	l, err := traffic.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := New(l, nil)
	r.Clean = func() func(string) string {
		return func(s string) string { return strings.ReplaceAll(s, "hunter22", "***") }
	}
	line := func(unit, program, priority, message string) string {
		return `{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1767290000000000","PRIORITY":"` + priority + `","SYSLOG_IDENTIFIER":"` + program + `","_SYSTEMD_UNIT":"` + unit + `","MESSAGE":` + message + "}\n"
	}
	for _, x := range []struct{ line, want string }{
		{line("kvguard-dnsmasq.service", "dnsmasq-dhcp", "6", `"DHCPACK(eth1) 192.168.1.20 02:00:00:00:00:20 laptop"`), "dhcp info dnsmasq-dhcp DHCPACK(eth1) 192.168.1.20 02:00:00:00:00:20 laptop"},
		{line("kvguard-dnsmasq.service", "dnsmasq", "4", `"no servers found"`), "dns warning dnsmasq no servers found"},
		{line("kvguard-pppoe@dsl.service", "pppd", "3", `"password hunter22 refused"`), "internet error pppd password *** refused"},
		{line("kvguardd.service", "kvguardd", "6", `"2027/01/01 18:00:00 INFO dynamic DNS updated name=a.example"`), "dynamic-dns info kvguardd dynamic DNS updated name=a.example"},
		{line("kvguardd.service", "kvguardd", "6", `"2027/01/01 18:00:00 INFO backup of containers and virtual machines is complete schedule=vpn"`), "workload-backup info kvguardd backup of containers and virtual machines is complete schedule=vpn"},
		{line("kvguardd.service", "kvguardd", "6", `"2027/01/01 18:00:00 ERROR request failed"`), "firewall error kvguardd request failed"},
		{line("kvguardd.service", "kvguardd", "6", `"2027/01/01 18:00:00 INFO audit user=ann action=\"Sign in\""`), ""},
		{line("kvguardd.service", "kvguardd", "6", `"2027/01/01 18:00:00 INFO event kind=link-down"`), ""},
		{line("kvguardd.service", "kvguardd", "6", `"setup code: ABCD"`), ""},
		{line("kvguard-platform.service", "k3s", "6", `"time=\"2027-01-01T18:00:00Z\" level=info msg=x"`), ""},
		{line("kvguard-platform.service", "k3s", "6", `"time=\"2027-01-01T18:00:00Z\" level=error msg=x"`), "modules error k3s msg=x"},
		{line("cron.service", "cron", "6", `"hello"`), ""},
		{line("kvguard-ups.service", "upsd", "6", `[104,105,255]`), "ups info upsd hi"},
		{line("cron.service\",\"_PID\":\"77\",\"UNIT\":\"kvguard-radius.service", "cron", "6", `"not systemd"`), ""},
		{line("init.scope\",\"_PID\":\"1\",\"UNIT\":\"kvguard-radius.service", "systemd", "6", `"Started it."`), "wifi-accounts info kvguard-radius Started it."},
	} {
		got := ""
		if err := parse(strings.NewReader(x.line), func(e entry) {
			if x, ok := r.event(e); ok {
				got = strings.Join([]string{string(*x.Part), string(*x.Level), *x.Name, *x.Text}, " ")
			}
		}); err != nil || got != x.want {
			t.Errorf("%s gives %q, want %q (%v)", x.line, got, x.want, err)
		}
	}
}

func TestOneServiceCannotFillTheLog(t *testing.T) {
	r := New(nil, nil)
	now := time.Now()
	count := func(p api.LogPart) (n int) {
		for range 5 * perMinute {
			if e := (api.Event{Part: &p, Text: model.Ptr("x")}); r.fits(&e, now) {
				n++
			}
		}
		return n
	}
	if n := count("reverse-proxy"); n != perMinute {
		t.Errorf("%d messages count", n)
	}
	if n := count("vpn"); n != perMinute {
		t.Errorf("another service can only write %d", n)
	}
	now = now.Add(time.Minute)
	if n := count("reverse-proxy"); n != perMinute {
		t.Errorf("%d messages count a minute later", n)
	}
}
