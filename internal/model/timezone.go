package model

import (
	"strings"
	"time"
	_ "time/tzdata" // the same zones on every machine
)

// timezone tells whether s names a time zone.
func timezone(s string) bool {
	if s == "Local" || strings.HasPrefix(s, "posix") || strings.HasPrefix(s, "right") {
		return false
	}
	_, err := time.LoadLocation(s)
	return err == nil
}

// Location is the time zone of the firewall.
func Location(c Config) *time.Location {
	if z := Str(c.System.Timezone); timezone(z) && z != "" {
		if l, err := time.LoadLocation(z); err == nil {
			return l
		}
	}
	return time.UTC
}
