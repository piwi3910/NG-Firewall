package update

import (
	"runtime"
	"strings"
	"testing"
)

func TestGraphicsOnlyWhenWanted(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("only for amd64")
	}
	// Somebody may have added it to get a picture.
	if s := entry("id", "6.12", "console=tty0 nomodeset", false, false); !strings.Contains(s, "nomodeset") {
		t.Error(s)
	}
	if s := entry("id", "6.12", "console=tty0 nomodeset", false, true); strings.Contains(s, "nomodeset") || !strings.Contains(s, "console=tty0") || !strings.Contains(s, "lockdown=integrity") {
		t.Error(s)
	}
}
