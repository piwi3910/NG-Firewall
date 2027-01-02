package render

import (
	"fmt"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// WatchdogRun is where the service that notices a hang tells its state.
const WatchdogRun = "/run/kvguard-watchdog"

// watchdog runs the service that restarts a machine that hangs. Each member of a
// cluster has its own.
func watchdog(r *Rendered, c model.Config, _ objects.Contents) {
	seconds, on := model.RestartsOnHang(c)
	if !on {
		return
	}
	file := GeneratedDir + "/watchdog.json"
	r.Files[file] = File{Mode: 0o644, Content: fmt.Sprintf("{\"seconds\": %d}\n", seconds)}
	r.Units = append(r.Units, Unit{Name: "kvguard-watchdog.service", Files: []string{file}, Optional: true})
}
