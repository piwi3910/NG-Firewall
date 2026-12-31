package system

import "testing"

func TestKeyboard(t *testing.T) {
	installer := "# KEYBOARD CONFIGURATION FILE\nXKBMODEL=\"pc105\"\nXKBLAYOUT=\"ch\"\nXKBVARIANT=\"fr\"\nXKBOPTIONS=\"\"\n"
	if k := chosen(installer); k == nil || *k != "ch-fr" {
		t.Errorf("the installer's choice is read as %v", k)
	}
	if k := chosen("XKBLAYOUT=\"us,ru\"\nXKBVARIANT=\",\"\n"); k != nil {
		t.Errorf("unknown layout is read as %v", *k)
	}
	if got := keyboard(installer, ""); got != installer {
		t.Errorf("no setting changes the file to\n%s", got)
	}
	ours := keyboard(installer, "us-dvorak")
	if k := chosen(ours); k == nil || *k != "us-dvorak" {
		t.Errorf("written as\n%s", ours)
	}
	if keyboard(ours, "us-dvorak") != ours {
		t.Error("the same layout changes the file")
	}
	if k := chosen(keyboard(ours, "")); k == nil || *k != "us" {
		t.Error("without the setting, our own layout stays")
	}
}
