package model

import (
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func TestSecretsAreHiddenAndKept(t *testing.T) {
	stored := Config{Interfaces: []api.Interface{{Name: "dsl", Password: Ptr("hunter2")}, {Name: "eth0"}}}
	shown := MaskSecrets(stored)
	if got := Str(shown.Interfaces[0].Password); got != SecretMask {
		t.Errorf("shown as %q", got)
	}
	if shown.Interfaces[1].Password != nil {
		t.Error("an unset password appeared")
	}
	RestoreSecrets(&shown, stored)
	if got := Str(shown.Interfaces[0].Password); got != "hunter2" {
		t.Errorf("restored as %q", got)
	}
	shown.Interfaces[0].Password = Ptr("new")
	RestoreSecrets(&shown, stored)
	if got := Str(shown.Interfaces[0].Password); got != "new" {
		t.Errorf("a new password became %q", got)
	}
	// The mask itself is never stored as a password.
	fresh := Config{Interfaces: []api.Interface{{Name: "other", Password: Ptr(SecretMask)}}}
	RestoreSecrets(&fresh, stored)
	if got := Str(fresh.Interfaces[0].Password); got != "" {
		t.Errorf("a mask without a stored password became %q", got)
	}
}
