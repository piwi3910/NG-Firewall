package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// States of a drive in the mirror.
const (
	driveGood       = api.DriveStateGood
	driveRebuilding = api.DriveStateRebuilding
	driveFailed     = api.DriveStateFailed
	driveMissing    = api.DriveStateMissing
)

// drive is a member of the mirror as it is now.
type drive struct {
	member
	path    string            // empty if it is gone
	parts   map[string]string // by array
	state   api.DriveState
	percent int
}

func sysfs(path ...string) string {
	b, _ := os.ReadFile(filepath.Join(append([]string{"/sys/block"}, path...)...))
	return strings.TrimSpace(string(b))
}

// memberState reads the words of the kernel about a part of an array.
func memberState(words string) api.DriveState {
	f := strings.Split(words, ",")
	switch {
	case words == "" || slices.Contains(f, "faulty"):
		return driveFailed
	case slices.Contains(f, "in_sync"):
		return driveGood
	}
	return driveRebuilding
}

// synced reads how far an array is, such as "1234 / 5678".
func synced(words string) float64 {
	a, b, ok := strings.Cut(words, " / ")
	x, err1 := strconv.ParseFloat(a, 64)
	y, err2 := strconv.ParseFloat(b, 64)
	if !ok || err1 != nil || err2 != nil || y == 0 {
		return 0
	}
	return x / y
}

// drives looks at all drives of the mirror.
func (m *mirror) drives() []drive {
	out := make([]drive, 0, len(m.Drives))
	for _, x := range m.Drives {
		d := drive{member: x, state: driveMissing, parts: map[string]string{}}
		esp, err := partition{Part: x.Part}.device()
		if err == nil {
			d.path, err = diskOf(esp)
		}
		if err != nil {
			d.path = ""
			out = append(out, d)
			continue
		}
		d.state = driveGood
		var done, all float64
		for i, name := range arrays {
			part := partOf(d.path, firstArray+i)
			size := float64(m.Sizes[name])
			all += size
			st := driveFailed
			if array, err := arrayDevice(m.Arrays[name]); err == nil {
				md := filepath.Base(array)
				words := sysfs(md, "md", "dev-"+filepath.Base(part), "state")
				if st = memberState(words); words != "" {
					d.parts[name] = part
				}
				if st == driveRebuilding {
					done += size * synced(sysfs(md, "md/sync_completed"))
				}
			}
			switch {
			case st == driveGood:
				done += size
			case st == driveFailed:
				d.state = driveFailed
			case d.state == driveGood:
				d.state = driveRebuilding
			}
		}
		d.percent = int(done * 100 / max(all, 1))
		out = append(out, d)
	}
	return out
}

// state sums up the drives.
func (m *mirror) state(ds []drive) api.DriveStatusState {
	if m.First != nil {
		return api.DriveStatusStatePreparing
	}
	st := api.DriveStatusStateMirrored
	for _, d := range ds {
		switch d.state {
		case driveFailed, driveMissing:
			return api.DriveStatusStateDegraded
		case driveRebuilding:
			st = api.DriveStatusStateRebuilding
		}
	}
	if len(ds) < 2 {
		return api.DriveStatusStateDegraded
	}
	return st
}

type blockDevice struct {
	Path        string        `json:"path"`
	Size        int64         `json:"size"`
	Model       string        `json:"model"`
	Serial      string        `json:"serial"`
	Type        string        `json:"type"`
	ReadOnly    bool          `json:"ro"`
	Table       string        `json:"pttype"`
	FS          string        `json:"fstype"`
	MountPoints []string      `json:"mountpoints"`
	Children    []blockDevice `json:"children"`
}

func (b blockDevice) mounted() bool {
	return slices.ContainsFunc(b.MountPoints, func(m string) bool { return m != "" }) || slices.ContainsFunc(b.Children, blockDevice.mounted)
}

func blockDevices() ([]blockDevice, error) {
	out, err := run("lsblk", "-Jbo", "PATH,SIZE,MODEL,SERIAL,TYPE,RO,PTTYPE,FSTYPE,MOUNTPOINTS")
	if err != nil {
		return nil, err
	}
	var x struct {
		Devices []blockDevice `json:"blockdevices"`
	}
	if err := json.Unmarshal([]byte(out), &x); err != nil {
		return nil, err
	}
	// Card readers without a card are drives too.
	return slices.DeleteFunc(x.Devices, func(b blockDevice) bool { return b.Type != "disk" || b.ReadOnly || b.Size < 1<<30 }), nil
}

func (m *Manager) busyDrives() bool { return m.system != "" && m.busy() }

// Drives is what to show about them.
func (m *Manager) Drives() (api.DriveStatus, error) {
	out := api.DriveStatus{State: api.DriveStatusStateSingle, Drives: []api.Drive{}}
	unsupported := func(reason string) (api.DriveStatus, error) {
		out.Reason = &reason
		return out, nil
	}
	if m.system == "" {
		return unsupported("Only a firewall that was installed from the ISO on a drive of 16 GB or more can mirror its drives.")
	}
	r, err := findRoot()
	if err != nil {
		return out, err
	}
	if err := r.canMirror(); err != nil {
		return unsupported(sentence(err.Error()))
	}
	out.Supported = true
	all, err := blockDevices()
	if err != nil {
		return out, err
	}
	first := ""
	var sizes map[string]int64
	mine := map[string]drive{}
	if r.Mirror == nil {
		if first, err = diskOf(r.device); err != nil {
			return out, err
		}
	} else {
		ds := r.Mirror.drives()
		out.State = r.Mirror.state(ds)
		sizes = r.Mirror.Sizes
		for _, d := range ds {
			if d.path == "" {
				out.Drives = append(out.Drives, api.Drive{Name: Missing, State: driveMissing})
			}
			mine[d.path] = d
		}
		if r.Mirror.First != nil {
			first = r.Mirror.First.disk()
		}
	}
	for _, b := range all {
		x := api.Drive{Name: strings.TrimPrefix(b.Path, "/dev/"), Size: &b.Size, State: api.DriveStateFree}
		if s := strings.TrimSpace(b.Model); s != "" {
			x.Model = &s
		}
		if s := strings.TrimSpace(b.Serial); s != "" {
			x.Serial = &s
		}
		no := func(reason string) { x.State, x.Reason = api.DriveStateUnusable, &reason }
		d, member := mine[b.Path]
		switch {
		case b.Path == first:
			x.State = api.DriveStateSystem
		case member:
			x.State = d.state
			if d.state == driveRebuilding {
				x.Percent = &d.percent
			}
		case b.mounted():
			no("It is in use")
		case sizes != nil && b.Size>>20 < needs(sizes):
			no(fmt.Sprintf("It is smaller than the %d MB that are needed", needs(sizes)<<20/1e6))
		case sizes == nil:
			if _, err := r.mirrorSizes(b.Path); err != nil {
				no(sentence(err.Error()))
			}
		}
		if x.State == api.DriveStateFree {
			used := b.Table != "" || b.FS != "" || len(b.Children) > 0
			x.Used = &used
		}
		out.Drives = append(out.Drives, x)
	}
	if j := readJob(drivesFile); j.Step != "" {
		out.Job = &struct {
			Error   *string                `json:"error,omitempty"`
			Percent int                    `json:"percent"`
			Step    api.DriveStatusJobStep `json:"step"`
		}{Percent: j.Percent, Step: api.DriveStatusJobStep(j.Step)}
		if j.Error != "" {
			out.Job.Error = &j.Error
		}
	}
	if s, err := readState(); err == nil && s.Last != nil && s.Last.Mirror && s.Last.Undone {
		out.Undone = &s.Last.Reason
	}
	return out, nil
}

func sentence(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// MirrorDrive erases a drive and keeps everything on it too.
func (m *Manager) MirrorDrive(name string) error {
	return m.changeDrive(name, "mirror", "/dev/"+name, func(d api.Drive) error {
		if d.State != api.DriveStateFree && d.State != driveFailed {
			if d.Reason != nil {
				return errors.New(*d.Reason)
			}
			return fmt.Errorf("the drive %s is in use already", name)
		}
		return nil
	})
}

// RemoveDrive takes a drive out of the mirror.
func (m *Manager) RemoveDrive(name string) error {
	device := "/dev/" + name
	if name == Missing {
		device = name
	}
	return m.changeDrive(name, "mirror-remove", device, func(d api.Drive) error {
		if !slices.Contains([]api.DriveState{driveGood, driveRebuilding, driveFailed, driveMissing}, d.State) {
			return fmt.Errorf("the drive %s is not part of a mirror", name)
		}
		return nil
	})
}

func (m *Manager) changeDrive(name, command, device string, check func(api.Drive) error) error {
	st, err := m.Drives()
	if err != nil {
		return err
	}
	if !st.Supported {
		return errors.New(*st.Reason)
	}
	if m.busy() {
		return ErrBusy
	}
	if st.State == api.DriveStatusStatePreparing {
		return errors.New("the drives are still being mirrored")
	}
	i := slices.IndexFunc(st.Drives, func(d api.Drive) bool { return d.Name == name })
	if i < 0 {
		return errors.New("there is no such drive on this firewall")
	}
	if err := check(st.Drives[i]); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.work(command, device)
}

// checkDrivesEvery is how often everything on the drives is read, which finds
// places that cannot be read any more while another drive still has them.
const checkDrivesEvery = 30 * 24 * time.Hour

// driveNotes is what the control service remembers.
type driveNotes struct {
	State   api.DriveStatusState `json:"state"`
	Checked time.Time            `json:"checked"`
	read    bool
	retry   time.Time
}

func notesFile() string { return filepath.Join(Dir, "drives.json") }

// watchDrives goes on with a mirror that is not complete, and tells when a drive
// fails.
func (m *Manager) watchDrives() {
	l, err := readLayout()
	if err != nil || l.Mirror == nil || m.busyDrives() {
		return
	}
	if uptime() > time.Minute {
		startArrays()
	}
	n := &m.drives
	if !n.read {
		_ = store.ReadJSON(notesFile(), n)
		n.read = true
	}
	if l.Mirror.First != nil {
		s, err := readState()
		if err != nil || s.Trial != nil || time.Now().Before(n.retry) {
			return
		}
		n.retry = time.Now().Add(time.Hour)
		if err := m.work("mirror-finish"); err != nil {
			slog.Error("going on with the mirror", "error", err)
		}
		return
	}
	ds := l.Mirror.drives()
	now, before := l.Mirror.state(ds), n.State
	if now == api.DriveStatusStateMirrored && time.Since(n.Checked) > checkDrivesEvery {
		if !n.Checked.IsZero() {
			l.Mirror.check()
		}
		n.Checked = time.Now()
	} else if now == before {
		return
	}
	n.State = now
	if err := store.WriteJSON(notesFile(), n); err != nil {
		slog.Error("remembering the state of the drives", "error", err)
	}
	if now == before {
		return
	}
	switch now {
	case api.DriveStatusStateDegraded:
		what := "is missing"
		name := "A drive"
		for _, d := range ds {
			if d.state == driveFailed {
				what, name = "failed", "The drive "+strings.TrimPrefix(d.path, "/dev/")
			}
		}
		events.Publish("storage-drive-failed", "drives", name+" "+what+". The firewall goes on with the other one. Replace it on the page Drives")
	case api.DriveStatusStateMirrored:
		events.Publish("storage-drive-back", "drives", "Everything is on all drives of the mirror")
	}
}

// startArrays starts arrays that wait for a drive that is gone. The initramfs
// only does that for the running system. The other one has to be there for
// updates.
func startArrays() {
	all, _ := filepath.Glob("/sys/block/md*")
	for _, a := range all {
		if sysfs(filepath.Base(a), "md/array_state") != "inactive" {
			continue
		}
		if _, err := run("mdadm", "--run", "/dev/"+filepath.Base(a)); err != nil {
			slog.Error("starting a part of the mirror", "error", err)
		}
	}
}

func (m *mirror) check() {
	for _, id := range m.Arrays {
		array, err := arrayDevice(id)
		if err == nil {
			err = os.WriteFile(filepath.Join("/sys/block", filepath.Base(array), "md/sync_action"), []byte("check"), 0o600)
		}
		if err != nil {
			slog.Error("checking the drives", "error", err)
		}
	}
}
