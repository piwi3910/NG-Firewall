package render

import (
	"fmt"

	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

// ups runs the driver of a UPS on a cable, and the NUT server through which
// ngfwd reads it. The names of the files are fixed in NUT.
func ups(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.HasUpsCable(c) {
		return
	}
	conf, server, users := GeneratedDir+"/ups.conf", GeneratedDir+"/upsd.conf", GeneratedDir+"/upsd.users"
	r.Files[conf] = File{Mode: 0o644, Content: header + fmt.Sprintf("[ups]\n\tdriver = \"%s\"\n\tport = \"auto\"\n", model.UpsDriver(*c.Ups))}
	r.Files[server] = File{Mode: 0o644, Content: header + "LISTEN 127.0.0.1 3493\n"}
	r.Files[users] = File{Mode: 0o644, Content: header}
	r.Units = append(r.Units,
		Unit{Name: "ngfw-ups-driver.service", Files: []string{conf}},
		Unit{Name: "ngfw-ups.service", Files: []string{conf, server, users}})
}
