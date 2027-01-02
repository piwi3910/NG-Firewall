package system

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const enoughQueues = 4

// steer lets the kernel spread received packets over all processor cores
// where the network card does not do it: cards with few queues, and ports with
// PPPoE, which cards tend to put in a single queue. One connection
// then gets up to half as fast again, but waking another core can cost each packet
// some 25 µs (test/speed). So a card with enough queues goes without.
func steer(r render.Rendered, sys string, cpus int) error {
	var errs []error
	for _, port := range r.Physical {
		queues, _ := filepath.Glob(filepath.Join(sys, port, "queues", "rx-*", "rps_cpus"))
		mask := "0"
		if cpus > 1 && (len(queues) < min(cpus, enoughQueues) || r.PPPoEPorts[port]) {
			mask = cpuMask(cpus)
		}
		for _, q := range queues {
			errs = append(errs, os.WriteFile(q, []byte(mask), 0o644))
		}
	}
	return errors.Join(errs...)
}

// cpuMask selects the first n processors, in the format of the kernel: groups
// of 32 bits in hexadecimal, highest first.
func cpuMask(n int) string {
	var groups []string
	for ; n > 0; n -= 32 {
		groups = append([]string{fmt.Sprintf("%x", uint32(1<<min(n, 32)-1))}, groups...)
	}
	for i := 1; i < len(groups); i++ {
		groups[i] = strings.Repeat("0", 8-len(groups[i])) + groups[i]
	}
	return strings.Join(groups, ",")
}

func steerHost(r render.Rendered) error { return steer(r, "/sys/class/net", runtime.NumCPU()) }
