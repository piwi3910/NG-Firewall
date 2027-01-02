package model

// Incidents reports whether the firewall looks for incidents.
func Incidents(c Config) bool { return c.Incidents != nil && Bool(c.Incidents.Enabled) }

func (v *checker) incidents() {
	if v.c.Incidents == nil {
		return
	}
	i := *v.c.Incidents
	if w := Word(i.Sensitivity); w != "" && !w.Valid() {
		v.add(at("incidents", "sensitivity"), "Choose low, normal or high")
	}
	if w := Word(i.Analysis); w != "" && !w.Valid() {
		v.add(at("incidents", "analysis"), "Choose on-request or automatic")
	}
}
