package update

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// Dir is shared by all systems on the disk.
	Dir = "/var/lib/kvguard-updates"
	// KeyDir has the public keys of those who may make updates.
	KeyDir = "/usr/share/kvguard/update-keys"
	// Command does the work, because the control service restarts meanwhile.
	Command = "/usr/lib/kvguard/kvguard-update"
	// jobFile tells the control service how far the work is.
	jobFile = "/run/kvguard-update.json"
	// drivesFile does the same for work on the drives.
	drivesFile = "/run/kvguard-drives.json"
	// configDir has a partition of its own. It also has the boot loader.
	configDir = "/var/lib/kvguard"
	grubDir   = configDir + "/boot/grub"
	logFile   = "/var/log/kvguard/update.log"
)

func packagesDir() string           { return filepath.Join(Dir, "packages") }
func previousDir() string           { return filepath.Join(Dir, "previous") }
func savedDir(system string) string { return filepath.Join(Dir, "saved", system) }

// File names in Dir.
const (
	stateFile  = "state.json"
	UpdateFile = "update.file"
	moduleFile = "module.file"
)

// System is a complete installation, on the partition with its name.
type System struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Installed time.Time `json:"installed"`
	// Started is false until the system was found good once.
	Started bool `json:"started,omitempty"`
	Failed  bool `json:"failed,omitempty"`
	// Reason is why an update could not go into the running system.
	Reason string `json:"reason,omitempty"`
	// Debian lists the newer parts of Debian that it was made for.
	Debian []Package `json:"debian,omitempty"`
	// Waiting are packages of Debian that a live update left as they were, since
	// a time. They need a restart.
	Waiting []string  `json:"waiting,omitempty"`
	Since   time.Time `json:"since,omitzero"`
}

// Trial is a start that has to prove itself.
type Trial struct {
	System string    `json:"system"`
	From   string    `json:"from"`
	Time   time.Time `json:"time"`
	Before Before    `json:"before"`
	// Problem is why the health check gave up.
	Problem string `json:"problem,omitempty"`
	// Mirror is set for the same system on mirrored drives. Without is a system
	// that did not come along.
	Mirror  bool   `json:"mirror,omitempty"`
	Without string `json:"without,omitempty"`
}

// Last is how the latest change of the system ended.
type Last struct {
	Version string    `json:"version"`
	From    string    `json:"from"`
	Undone  bool      `json:"undone"`
	Reason  string    `json:"reason,omitempty"`
	Time    time.Time `json:"time"`
	Mirror  bool      `json:"mirror,omitempty"` // the version is the same, but on mirrored drives
	Live    bool      `json:"live,omitempty"`   // without a restart
	Debian  bool      `json:"debian,omitempty"` // the version is the same, but parts of Debian are newer
	Module  string    `json:"module,omitempty"` // the versions are those of this module
}

// Live is an update of the running system that has to prove itself.
type Live struct {
	System string    `json:"system"`
	From   string    `json:"from"`
	To     string    `json:"to"`
	Time   time.Time `json:"time"`
	Before Before    `json:"before"`
	Module string    `json:"module,omitempty"` // From and To are versions of this module
}

// State is what is known about the systems on the disk.
type State struct {
	Systems []System `json:"systems"`
	Trial   *Trial   `json:"trial,omitempty"`
	Last    *Last    `json:"last,omitempty"`
	Live    *Live    `json:"live,omitempty"`
	// Patches counts live updates since the other system was made.
	Patches int `json:"patches,omitempty"`
}

func (s *State) find(name string) *System {
	for i := range s.Systems {
		if s.Systems[i].Name == name {
			return &s.Systems[i]
		}
	}
	return nil
}

func (s *State) version(name string) string {
	if x := s.find(name); x != nil {
		return x.Version
	}
	return name
}

func readState() (State, error) {
	var s State
	err := store.ReadJSON(filepath.Join(Dir, stateFile), &s)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return s, err
}

func (s State) save() error { return store.WriteJSON(filepath.Join(Dir, stateFile), s) }

// Steps of a job.
const (
	StepDownload    = "downloading"
	StepInstall     = "installing"
	StepRestart     = "restarting"
	StepBackup      = "backing-up"
	StepCheck       = "checking"
	StepSynchronize = "synchronizing"
	StepCopy        = "copying"
	StepData        = "moving-data"
	StepAdd         = "adding"
	StepRemove      = "removing"
)

// Job is work going on, or the error it ended with.
type Job struct {
	Step    string `json:"step"`
	Percent int    `json:"percent"`
	Error   string `json:"error,omitempty"`
}

func (j Job) save() error { return store.WriteJSON(jobFile, j) }

func (j Job) saveDrives() error { return store.WriteJSON(drivesFile, j) }

// Run does work and leaves its error for the control service to show.
func (Job) Run(work func() error) error { return runJob(jobFile, work) }

// RunDrives does the same for work on the drives.
func (Job) RunDrives(work func() error) error { return runJob(drivesFile, work) }

func runJob(file string, work func() error) error {
	err := work()
	j := readJob(file)
	if err != nil {
		j.Error = err.Error()
		return errors.Join(err, store.WriteJSON(file, j))
	}
	if j.Step != StepRestart {
		if err = os.Remove(file); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	}
	return err
}

func readJob(file string) Job {
	var j Job
	_ = store.ReadJSON(file, &j) // there is none most of the time
	return j
}
