package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestOwnDNS(t *testing.T) {
	c := home()
	c.Dns.Domain = model.Ptr("home.arpa")
	c.Dns.Domains = &[]api.ForwardDomain{{Name: "corp.example.", Servers: &[]string{"10.0.0.53"}}}
	c.Dns.Hosts = &[]api.DnsHost{{Name: "nas", Address: "192.168.1.10", Ipv6: model.Ptr("fd00::10")}, {Name: "*.app.example", Address: "192.168.1.20"}}
	r := Render(c, nil)
	if _, on := r.Files[OwnDNSFile]; on {
		t.Error("runs without need")
	}
	contains(t, r.Files[DnsmasqFile].Content, "address=/*.app.example/192.168.1.20\n", "local=/*.app.example/\n")

	contains(t, r.Files[DnsHostsFile].Content, "192.168.1.10 nas.home.arpa nas\n", "fd00::10 nas.home.arpa nas\n")

	c.System.DnsServers = &[]string{"1.1.1.1", "2606:4700:4700::1111"}
	r = Render(c, nil)
	s := r.Files[OwnDNSFile].Content
	contains(t, s, "listen-address=127.0.0.2\n", "server=1.1.1.1\n", "server=//127.0.0.1\n", "server=/home.arpa/127.0.0.1\n", "server=/corp.example/127.0.0.1\n", "server=/*.app.example/127.0.0.1\n")
	if strings.Contains(r.Files[DnsmasqFile].Content, "1.1.1.1") {
		t.Error("the network uses the servers of the firewall")
	}
	if _, err := exec.LookPath("dnsmasq"); err != nil {
		t.Skip("no dnsmasq here")
	}
	for name, content := range map[string]string{"own": s, "network": r.Files[DnsmasqFile].Content} {
		f := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("dnsmasq", "--test", "-C", f).CombinedOutput(); err != nil {
			t.Errorf("%s: %s", name, out)
		}
	}
}

// A change of the main file restarts the DNS server, one of the other does not.
func TestMachinesKeepTheDnsServer(t *testing.T) {
	c := home()
	before := Render(c, nil)
	c.VirtualMachines = &[]api.VirtualMachine{{Name: "unifi", Interface: "eth1", Address: "192.168.1.9"}}
	c.Dns.Hosts = &[]api.DnsHost{{Name: "unifi", Address: "192.168.1.9"}}
	c.Dhcp[0].Reservations = &[]api.Reservation{{Name: "printer", Mac: "00-11-22-33-44-55", Address: "192.168.1.20"}}
	after := Render(c, nil)
	if before.Files[DnsmasqFile].Content != after.Files[DnsmasqFile].Content {
		t.Error("the DNS server would restart")
	}
	contains(t, after.Files[DhcpHostsFile].Content, model.MachineAddress((*c.VirtualMachines)[0])+",ignore\n", "00:11:22:33:44:55,192.168.1.20,printer\n")
}
