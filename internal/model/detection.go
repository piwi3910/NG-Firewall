package model

import "github.com/azrtydxb/Kuvryn-Guard/internal/api"

func (v *checker) deviceDetection() {
	if d := v.c.DeviceDetection; d != nil {
		within(v, at("deviceDetection", "forgetDays"), d.ForgetDays, 1, 365)
	}
	for _, d := range v.c.Devices {
		if d.Kind != nil && !d.Kind.Valid() {
			v.add(at("devices", d.Name, "kind"), "%q is not a kind of device", *d.Kind)
		}
		if d.System != nil && !d.System.Valid() {
			v.add(at("devices", d.Name, "system"), "%q is not an operating system that the firewall knows", *d.System)
		}
	}
	off := v.c.DeviceDetection != nil && Bool(v.c.DeviceDetection.Disabled)
	for _, a := range v.c.Addresses {
		for _, k := range List(a.Kinds) {
			if !k.Valid() {
				v.add(at("addresses", a.Name, "kinds"), "%q is not a kind of device", k)
			}
		}
		for _, s := range List(a.Systems) {
			if !s.Valid() {
				v.add(at("addresses", a.Name, "systems"), "%q is not an operating system that the firewall knows", s)
			}
		}
		if n := len(List(a.Kinds)) + len(List(a.Systems)); n > 0 && a.Type != api.AddressTypeDevice {
			v.add(at("addresses", a.Name, "kinds"), "A %s object has no kinds or systems of devices", a.Type)
		} else if n > 0 && off {
			v.add(at("addresses", a.Name, "kinds"), "Device detection is off, so nothing can be recognised. Turn it on or name the devices")
		}
	}
}
