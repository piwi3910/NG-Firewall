package machines

import (
	"os"

	"golang.org/x/sys/unix"
)

// noCow is FS_NOCOW_FL of linux/fs.h.
const noCow = 0x00800000

// noCopyOnWrite lets new files in dir be changed in place on btrfs. Otherwise a disk
// falls into many pieces, and its checksums go wrong when a system changes what is being
// written. Other file systems do so anyway and refuse this.
func noCopyOnWrite(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	defer f.Close()
	if flags, err := unix.IoctlGetInt(int(f.Fd()), unix.FS_IOC_GETFLAGS); err == nil {
		_ = unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, flags|noCow)
	}
}
