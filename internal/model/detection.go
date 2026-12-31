package model

func (v *checker) deviceDetection() {
	if d := v.c.DeviceDetection; d != nil {
		within(v, at("deviceDetection", "forgetDays"), d.ForgetDays, 1, 365)
	}
	for _, d := range v.c.Devices {
		if d.Kind != nil && !d.Kind.Valid() {
			v.add(at("devices", d.Name, "kind"), "%q is not a kind of device", *d.Kind)
		}
	}
}
