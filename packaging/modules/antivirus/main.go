// Command first-signatures waits until the malware scanner has signatures. The
// scanner does not start without them, and its container has no shell:
//
//	first-signatures DIRECTORY COMMAND...
//
// It runs the command until they are there. When they are from an earlier
// start, it does nothing, so the scanner also starts without internet.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// A line that is down for a moment must not leave the firewall without a scanner
// for long. Who asks too often is shut out for a day, but freshclam remembers
// that and does not ask then.
const (
	firstWait = 30 * time.Second
	maxWait   = 5 * time.Minute
)

// complete reports whether dir has both large lists.
func complete(dir string) bool {
	for _, n := range []string{"main", "daily"} {
		if l, _ := filepath.Glob(filepath.Join(dir, n+".c[lv]d")); len(l) == 0 {
			return false
		}
	}
	return true
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "use: first-signatures DIRECTORY COMMAND...")
		os.Exit(2)
	}
	for wait := firstWait; !complete(os.Args[1]); wait = min(2*wait, maxWait) {
		c := exec.Command(os.Args[2], os.Args[3:]...)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		err := c.Run()
		if complete(os.Args[1]) {
			return
		}
		fmt.Fprintf(os.Stderr, "no signatures yet: %v. The next try is in %s\n", err, wait)
		time.Sleep(wait)
	}
}
