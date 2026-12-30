package update

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/store"
)

const (
	// Dir is shared by all systems on the disk.
	Dir = "/var/lib/ngfw-updates"
	// KeyDir has the public keys of those who may make updates.
	KeyDir = "/usr/share/ngfw/update-keys"
	// Command does the work, because the control service restarts meanwhile.
	Command = "/usr/lib/ngfw/ngfw-update"
	// jobFile tells the control service how far the work is.
	jobFile = "/run/ngfw-update.json"
	// configDir has a partition of its own. It also has the boot loader.
	configDir = "/var/lib/ngfw"
	grubDir   = configDir + "/boot/grub"
	logFile   = "/var/log/ngfw/update.log"
)

func packagesDir() string           { return filepath.Join(Dir, "packages") }
func savedDir(system string) string { return filepath.Join(Dir, "saved", system) }

// File names in Dir.
const (
	stateFile  = "state.json"
	UpdateFile = "update.file"
)

// System is a complete installation, in a Btrfs subvolume with its name.
type System struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Installed time.Time `json:"installed"`
	// Started is false until the system was found good once.
	Started bool `json:"started,omitempty"`
	Failed  bool `json:"failed,omitempty"`
}

// Trial is a start that has to prove itself.
type Trial struct {
	System string    `json:"system"`
	From   string    `json:"from"`
	Time   time.Time `json:"time"`
	Before Before    `json:"before"`
	// Problem is why the health check gave up.
	Problem string `json:"problem,omitempty"`
}

// Last is how the latest change of the system ended.
type Last struct {
	Version string    `json:"version"`
	From    string    `json:"from"`
	Undone  bool      `json:"undone"`
	Reason  string    `json:"reason,omitempty"`
	Time    time.Time `json:"time"`
}

// State is what is known about the systems on the disk.
type State struct {
	Systems []System `json:"systems"`
	Trial   *Trial   `json:"trial,omitempty"`
	Last    *Last    `json:"last,omitempty"`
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
	StepDownload = "downloading"
	StepInstall  = "installing"
	StepRestart  = "restarting"
)

// Job is work going on, or the error it ended with.
type Job struct {
	Step    string `json:"step"`
	Percent int    `json:"percent"`
	Error   string `json:"error,omitempty"`
}

func (j Job) save() error { return store.WriteJSON(jobFile, j) }

// Run does work and leaves its error for the control service to show.
func (Job) Run(work func() error) error {
	err := work()
	if err != nil {
		j := readJob()
		j.Error = err.Error()
		return errors.Join(err, j.save())
	}
	if readJob().Step != StepRestart {
		err = os.Remove(jobFile)
	}
	return err
}

func readJob() Job {
	var j Job
	_ = store.ReadJSON(jobFile, &j) // there is none most of the time
	return j
}
