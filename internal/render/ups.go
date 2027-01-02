package render

import (
	"fmt"
	"net"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// ups runs the driver of a UPS on a cable or with its own network card, and the NUT server through which
// kvguardd reads it. The names of the files are fixed in NUT.
func ups(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.HasUpsDriver(c) {
		return
	}
	conf, server, users := GeneratedDir+"/ups.conf", GeneratedDir+"/upsd.conf", GeneratedDir+"/upsd.users"
	driver := "kvguard-ups-driver.service"
	r.Files[conf] = File{Mode: 0o644, Content: header + fmt.Sprintf("[ups]\n\tdriver = \"%s\"\n\tport = \"auto\"\n", model.UpsDriver(*c.Ups))}
	if !model.HasUpsCable(c) {
		driver = "kvguard-ups-snmp.service"
		r.Files[conf] = File{Mode: 0o640, Group: "nut", Content: header + upsSnmp(*c.Ups)}
	}
	r.Files[server] = File{Mode: 0o644, Content: header + "LISTEN 127.0.0.1 3493\n"}
	r.Files[users] = File{Mode: 0o644, Content: header}
	r.Units = append(r.Units,
		Unit{Name: driver, Files: []string{conf}},
		Unit{Name: "kvguard-ups.service", Files: []string{conf, server, users}})
}

// upsSnmp is the section for a UPS with a network card, see snmp-ups(8). The
// driver finds out by itself which brand it is.
func upsSnmp(u api.Ups) string {
	var b strings.Builder
	p := func(k, v string) {
		fmt.Fprintf(&b, "\t%s = \"%s\"\n", k, strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v))
	}
	b.WriteString("[ups]\n")
	p("driver", "snmp-ups")
	server := model.UpsServer(u)
	if host, _, _ := net.SplitHostPort(server); strings.Contains(host, ":") {
		server = "udp6:" + server
	}
	p("port", server)
	// Its usual 30 seconds are long for a battery that lasts a few minutes.
	p("pollfreq", "10")
	version := model.UpsSnmpVersion(u)
	p("snmp_version", string(version))
	if version != api.UpsSnmpVersionV3 {
		p("community", model.Str(u.Community))
		return b.String()
	}
	authentication, encryption := api.UpsAuthenticationSha, api.UpsEncryptionAes
	if model.Str((*string)(u.Authentication)) != "" {
		authentication = *u.Authentication
	}
	if model.Str((*string)(u.Encryption)) != "" {
		encryption = *u.Encryption
	}
	name := func(s string) string { return strings.ToUpper(strings.ReplaceAll(s, "-", "")) }
	p("secName", model.Str(u.Username))
	p("authProtocol", name(string(authentication)))
	p("authPassword", model.Str(u.Password))
	if encryption == api.UpsEncryptionNone {
		p("secLevel", "authNoPriv")
		return b.String()
	}
	secret := model.Str(u.EncryptionPassword)
	if secret == "" {
		secret = model.Str(u.Password)
	}
	p("secLevel", "authPriv")
	p("privProtocol", name(string(encryption)))
	p("privPassword", secret)
	return b.String()
}
