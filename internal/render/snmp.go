package render

import (
	"fmt"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

const (
	SnmpUnit = "kvguard-snmp.service"
	SnmpFile = GeneratedDir + "/snmpd.conf"
)

func init() {
	inputRules = append(inputRules, snmpInput)
	objectUsers = append(objectUsers, func(c model.Config) []string {
		s, _ := model.SnmpOn(c)
		return model.List(s.Sources)
	})
}

// snmpInput lets the chosen zones ask, from the chosen addresses.
func snmpInput(c model.Config) []string {
	s, on := model.SnmpOn(c)
	if !on {
		return nil
	}
	var ports []string
	for _, z := range c.Zones {
		for _, n := range model.List(s.Zones) {
			if n == z.Name {
				ports = append(ports, z.Interfaces...)
			}
		}
	}
	if len(ports) == 0 {
		return nil
	}
	in := "iifname " + quoted(ports) + " "
	if len(model.List(s.Sources)) == 0 {
		return []string{in + "udp dport 161 accept"}
	}
	var out []string
	for _, o := range model.List(s.Sources) {
		out = append(out,
			fmt.Sprintf("%sip saddr @%s udp dport 161 accept", in, setName(true, o)),
			fmt.Sprintf("%sip6 saddr @%s udp dport 161 accept", in, setName(false, o)))
	}
	return out
}

// snmpView is what may be read. It leaves out programs with their arguments,
// installed packages and the settings of the service itself.
var snmpView = []struct{ oid, what string }{
	{".1.3.6.1.2.1.1", "system"},
	{".1.3.6.1.2.1.2", "interfaces"},
	{".1.3.6.1.2.1.4", "addresses, routes and neighbours"},
	{".1.3.6.1.2.1.5", "ICMP"},
	{".1.3.6.1.2.1.6", "TCP"},
	{".1.3.6.1.2.1.7", "UDP"},
	{".1.3.6.1.2.1.25.1", "uptime of the machine"},
	{".1.3.6.1.2.1.25.2", "storage"},
	{".1.3.6.1.2.1.25.3", "processors and other devices"},
	{".1.3.6.1.2.1.31", "64-bit interface counters"},
	{".1.3.6.1.2.1.55", "IPv6"},
	{".1.3.6.1.4.1.2021.4", "memory"},
	{".1.3.6.1.4.1.2021.9", "disks"},
	{".1.3.6.1.4.1.2021.10", "load"},
	{".1.3.6.1.4.1.2021.11", "processor use"},
	{".1.3.6.1.4.1.2021.13.15", "disk activity"},
	{".1.3.6.1.4.1.2021.13.16", "temperatures"},
}

func snmp(r *Rendered, c model.Config, _ objects.Contents) {
	s, on := model.SnmpOn(c)
	if !on {
		return
	}
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	b.WriteString(header)
	// The firewall rules decide who reaches this.
	p("agentaddress udp:161,udp6:161")
	for _, v := range snmpView {
		p("# %s\nview firewall included %s", v.what, v.oid)
	}
	for _, u := range model.List(s.Users) {
		snmpUser(p, u)
	}
	if x := model.Str(s.Community); x != "" {
		p(`rocommunity "%s" default -V firewall`, x)
		p(`rocommunity6 "%s" default -V firewall`, x)
	}
	for _, x := range [][2]string{{"sysLocation", model.Str(s.Location)}, {"sysContact", model.Str(s.Contact)}} {
		if v := strings.TrimSpace(x[1]); v != "" {
			p("%s %s", x[0], v)
		}
	}
	// Without it, the table of disks is empty.
	p("includeAllDisks 10%%")
	p("sysServices 76\ndontLogTCPWrappersConnects yes")
	r.Files[SnmpFile] = File{Content: b.String(), Mode: 0o600}
	r.Units = append(r.Units, Unit{Name: SnmpUnit, Files: []string{SnmpFile}})
}

func snmpUser(p func(string, ...any), u api.SnmpUser) {
	enc := model.Str(u.EncryptionPassword)
	if enc == "" {
		enc = model.Str(u.Password)
	}
	p(`createUser %s SHA-256 "%s" AES "%s"`, u.Name, model.Str(u.Password), enc)
	p("rouser %s priv -V firewall", u.Name)
}
