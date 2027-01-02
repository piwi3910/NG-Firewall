// Package spanning keeps bridges free of loops with the Rapid Spanning Tree Protocol.
//
// The kernel itself only knows the STP of 1998, which needs half a minute for each change. It
// leaves the protocol to another program when /sbin/bridge-stp says so: mstpd, which this
// package starts, sets up and asks how things are.
package spanning

import (
	"encoding/json"
	"os"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	// RunDir has one file for each bridge that mstpd does, which /sbin/bridge-stp looks for.
	RunDir = "/run/kvguard-stp"
	// StatusFile has a list of api.SpanningTreeStatus.
	StatusFile = RunDir + "/status.json"
)

// Bridge is a bridge with a spanning tree.
type Bridge struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Priority int    `json:"priority"`
	Ports    []Port `json:"ports"`
}

// Port is a member of a bridge in the configuration. Containers and virtual machines add ports
// that are not there.
type Port struct {
	Name string `json:"name"`
	// Edge ports forward at once.
	Edge bool `json:"edge,omitempty"`
	// Guard shuts the port down when a BPDU arrives.
	Guard bool `json:"guard,omitempty"`
	// NoRoot keeps the port from leading to the root bridge (root guard).
	NoRoot bool `json:"noRoot,omitempty"`
	// Silent ports neither send BPDUs nor listen to them.
	Silent bool `json:"silent,omitempty"`
	// Off says that the configuration keeps the port down.
	Off bool `json:"off,omitempty"`
}

// Status tells how the bridges are, or nothing while the service does not run.
func Status() []api.SpanningTreeStatus { return read(StatusFile) }

// Guarded lists the ports that BPDU guard shut down.
func Guarded() []string {
	var out []string
	for _, b := range Status() {
		for _, p := range b.Ports {
			if p.State == api.SpanningTreePortStateGuarded {
				out = append(out, p.Name)
			}
		}
	}
	return out
}

func read(file string) []api.SpanningTreeStatus {
	out := []api.SpanningTreeStatus{}
	i, err := os.Stat(file)
	if err != nil || time.Since(i.ModTime()).Abs() > 30*time.Second {
		return out
	}
	if b, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}
