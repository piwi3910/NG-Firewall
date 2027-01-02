package system

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	keyboardFile = "/etc/default/keyboard"
	keyboardMark = "# From the setting system keyboard of Kuvryn Guard"
	// From before the product had its name.
	oldKeyboardMark = "# From the setting system keyboard of NG Firewall"
)

// keyboard returns the new content of Debian's file for the layout, given the
// present one. Without a layout, the choice of the installer stays.
func keyboard(now, layout string) string {
	if layout == "" {
		if !strings.HasPrefix(now, keyboardMark) && !strings.HasPrefix(now, oldKeyboardMark) {
			return now
		}
		layout = "us"
	}
	name, variant, _ := strings.Cut(layout, "-")
	return fmt.Sprintf("%s\nXKBMODEL=\"pc105\"\nXKBLAYOUT=\"%s\"\nXKBVARIANT=\"%s\"\nXKBOPTIONS=\"\"\nBACKSPACE=\"guess\"\n", keyboardMark, name, variant)
}

var keyboardSetting = regexp.MustCompile(`(?m)^(XKBLAYOUT|XKBVARIANT)="?([^"\n]*)"?$`)

// Keyboard returns the layout that was chosen in the installer, or nil if the
// configuration has no name for it.
func Keyboard() *api.SystemKeyboard {
	b, _ := os.ReadFile(keyboardFile)
	return chosen(string(b))
}

func chosen(file string) *api.SystemKeyboard {
	found := map[string]string{}
	for _, m := range keyboardSetting.FindAllStringSubmatch(file, -1) {
		found[m[1]] = m[2]
	}
	k := api.SystemKeyboard(strings.TrimSuffix(found["XKBLAYOUT"]+"-"+found["XKBVARIANT"], "-"))
	if !k.Valid() {
		return nil
	}
	return &k
}
