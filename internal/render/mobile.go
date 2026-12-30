package render

import (
	"slices"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

// modem runs the service that knows modems, for internal/mobile.
func modem(r *Rendered, c model.Config, _ objects.Contents) {
	if slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return i.Type == api.InterfaceTypeMobile }) {
		r.Units = append(r.Units, Unit{Name: "ModemManager.service"})
	}
}
