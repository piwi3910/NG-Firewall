package model

import (
	"github.com/piwi3910/NG-Firewall/internal/api"
)

// ActiveLimits lists the speed limits for devices that are on.
func ActiveLimits(c Config) []api.DeviceLimit {
	var out []api.DeviceLimit
	for _, l := range List(c.DeviceLimits) {
		if !Bool(l.Disabled) {
			out = append(out, l)
		}
	}
	return out
}

func (v *checker) deviceLimits() {
	ls := List(v.c.DeviceLimits)
	keys(v, "deviceLimits", ls, func(l api.DeviceLimit) string { return l.Name }, nameRE, nameRule)
	devices := byKey(v.c.Devices, func(d api.Device) string { return d.Name })
	addrs := byKey(v.c.Addresses, func(a api.Address) string { return a.Name })
	zones := byKey(v.c.Zones, func(z api.Zone) string { return z.Name })
	for _, l := range ls {
		p := func(f string) []string { return at("deviceLimits", l.Name, f) }
		refs(v, devices, "device", List(l.Devices), p("devices"))
		refs(v, addrs, "address object", List(l.Addresses), p("addresses"))
		refs(v, zones, "zone", List(l.Zones), p("zones"))
		refs(v, zones, "zone", List(l.With), p("with"))
		if len(List(l.Devices))+len(List(l.Addresses))+len(List(l.Zones)) == 0 {
			v.add(at("deviceLimits", l.Name), "Choose devices, addresses or zones to limit")
		}
		if l.DownloadMbit == nil && l.UploadMbit == nil {
			v.add(p("downloadMbit"), "Enter a speed for download, upload or both")
		}
		within(v, p("downloadMbit"), l.DownloadMbit, 1, 100000)
		within(v, p("uploadMbit"), l.UploadMbit, 1, 100000)
	}
}
