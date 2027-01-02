package update

import (
	"errors"
	"io/fs"
	"os"
)

// graphicsFile is there while a container uses a graphics processor whose driver only
// starts if the kernel was told so. A copy of the system has it too.
const graphicsFile = "/etc/kvguard/graphics"

func graphics() bool {
	_, err := os.Stat(graphicsFile)
	return err == nil
}

// Graphics lets drivers of graphics processors start from the next start of the firewall
// on, or no longer.
func Graphics(on bool) error {
	if on == graphics() {
		return nil
	}
	if on {
		if err := os.WriteFile(graphicsFile, nil, 0o644); err != nil {
			return err
		}
	} else if err := os.Remove(graphicsFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return Entry()
}
