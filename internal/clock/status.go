package clock

import (
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ptp"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	maxClients = 200
	never      = 1<<32 - 1 // what chrony says instead of a number of seconds
	// ownClock is the reference of chrony when it serves its own clock.
	ownClock = "7F7F0101"
)

// chronyc asks chrony, and returns the fields of each line of the answer.
func chronyc(ctx context.Context, args ...string) ([][]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "chronyc", append([]string{"-c", "-h", render.ChronyRun + "/chronyd.sock"}, args...)...).Output()
	if err != nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return nil, errors.New(s)
		}
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(out)))
	r.FieldsPerRecord = -1
	return r.ReadAll()
}

// row reads the fields of a line. Fields that a version of chrony does not have
// read as nothing.
type row []string

func (r row) text(n int) string {
	if n < len(r) {
		return r[n]
	}
	return ""
}

func (r row) float(n int) float64 { f, _ := strconv.ParseFloat(r.text(n), 64); return f }
func (r row) whole(n int) int64   { i, _ := strconv.ParseInt(r.text(n), 10, 64); return i }

// seconds returns how long ago something was, or nil for never.
func (r row) seconds(n int) *int64 {
	if i := r.whole(n); r.text(n) != "" && i != never {
		return &i
	}
	return nil
}

var states = map[string]api.TimeSourceStatusState{
	"*": api.TimeSourceStatusStateFollowed, "+": api.TimeSourceStatusStateCombined, "-": api.TimeSourceStatusStateSpare,
	"x": api.TimeSourceStatusStateWrong, "~": api.TimeSourceStatusStateUnsteady,
}

// state asks chrony about the clock and its sources.
func (m *Manager) state(ctx context.Context) (api.TimeStatus, error) {
	st := api.TimeStatus{Sources: []api.TimeSourceStatus{}, Receivers: []api.TimeReceiver{}, Clients: []api.TimeClient{}}
	track, err := m.ask(ctx, "tracking")
	if err != nil || len(track) == 0 {
		return st, errors.Join(errors.New("the time service does not answer"), err)
	}
	names, err := m.ask(ctx, "-N", "sources")
	if err != nil {
		return st, err
	}
	numbers, err := m.ask(ctx, "-n", "sources")
	if err != nil {
		return st, err
	}
	checks, _ := m.ask(ctx, "-N", "authdata") // only for how answers are checked

	m.mu.Lock()
	clocks := render.TimeClocks(m.c)
	m.mu.Unlock()
	reached := false
	for n, x := range names {
		r := row(x)
		s := api.TimeSourceStatus{Name: r.text(2), State: states[r.text(1)], LastSeconds: r.seconds(6)}
		if s.State == "" {
			s.State = api.TimeSourceStatusStateUnusable
		}
		reach, _ := strconv.ParseUint(r.text(5), 8, 8)
		s.Answered = bits.OnesCount64(reach)
		reached = reached || reach > 0
		if reach > 0 {
			s.Stratum = model.Ptr(int(r.whole(3)))
			s.OffsetSeconds, s.ErrorSeconds = model.Ptr(r.float(7)), model.Ptr(r.float(9))
		}
		if r.text(0) == "#" {
			i := slices.IndexFunc(clocks, func(t render.TimeClock) bool { return s.Name == t.ID || s.Name == t.PulseID })
			if i < 0 {
				continue // of a configuration that is just being replaced
			}
			if s.Name == clocks[i].PulseID {
				s.Pulse = model.Ptr(true)
				if reach == 0 && clocks[i].Source.Type == api.TimeSourceTypeGps {
					continue // most receivers have none
				}
			}
			s.Name = clocks[i].Source.Name
		} else {
			if len(numbers) == len(names) {
				if a := row(numbers[n]).text(2); a != s.Name && !strings.HasPrefix(a, "ID#") {
					s.Address = &a
				}
			}
			for _, c := range checks {
				if c := row(c); c.text(0) == s.Name {
					switch {
					case c.text(1) == "NTS" && c.whole(8) > 0:
						s.Authenticated = model.Ptr(api.TimeSourceStatusAuthenticatedNts)
					case c.text(1) == "SK":
						s.Authenticated = model.Ptr(api.TimeSourceStatusAuthenticatedKey)
					}
				}
			}
		}
		if s.State == api.TimeSourceStatusStateFollowed {
			st.Source = &s.Name
		}
		st.Sources = append(st.Sources, s)
	}

	t := row(track[0])
	st.Answers = true
	st.Synchronized = t.text(13) != "Not synchronised" && t.text(0) != ownClock && t.text(0) != "00000000" && reached
	if st.Synchronized {
		st.Stratum = model.Ptr(int(t.whole(2)))
		st.OffsetSeconds = model.Ptr(-t.float(4))
		// As chrony counts it: half the way there and back, and all that is not known.
		off := t.float(4)
		st.AccuracySeconds = model.Ptr(max(off, -off) + t.float(10)/2 + t.float(11))
	}
	return st, nil
}

// Status describes the clock, its sources and who asks this firewall.
func (m *Manager) Status(ctx context.Context) api.TimeStatus {
	st, err := m.state(ctx)
	if err != nil {
		st.Error = model.Ptr(err.Error())
	}
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	for _, s := range m.receivers() {
		if s.def.Source.Type == api.TimeSourceTypePtp {
			continue // in the list of interfaces with PTP
		}
		st.Receivers = append(st.Receivers, s.view())
	}
	if l := ptp.Status(); len(l) > 0 {
		st.Ptp = &l
	}
	st.Serving = model.ServesTime(c)
	if err != nil || !st.Serving {
		return st
	}
	st.Encrypted = model.Ptr(model.Str(c.Ntp.Certificate) != "")
	if x, err := m.ask(ctx, "serverstats"); err == nil && len(x) > 0 {
		st.Requests, st.Dropped = model.Ptr(row(x[0]).whole(0)), model.Ptr(row(x[0]).whole(1))
	}
	list, _ := m.ask(ctx, "-n", "clients")
	for _, x := range list {
		if r := row(x); r.whole(1) > 0 {
			st.Clients = append(st.Clients, api.TimeClient{Address: r.text(0), Requests: r.whole(1), Dropped: r.whole(2), LastSeconds: r.seconds(5)})
		}
	}
	ago := func(c api.TimeClient) int64 {
		if c.LastSeconds == nil {
			return never
		}
		return *c.LastSeconds
	}
	slices.SortStableFunc(st.Clients, func(a, b api.TimeClient) int { return cmp.Compare(ago(a), ago(b)) })
	st.Clients = st.Clients[:min(len(st.Clients), maxClients)]
	return st
}

// Abilities tells what each port can do for PTP.
func (m *Manager) Abilities() []api.PtpAbility {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	out := []api.PtpAbility{}
	for _, i := range c.Interfaces {
		if !model.PtpCan(i) {
			continue
		}
		s, err := ptp.Look(i.Name)
		if err != nil {
			continue
		}
		a := api.PtpAbility{Interface: i.Name, Hardware: s.Hardware, Software: s.Software}
		if s.Hardware {
			a.Clock = model.Ptr(fmt.Sprintf("/dev/ptp%d", s.Clock))
		}
		out = append(out, a)
	}
	return out
}

// Devices lists what a time source can use on this machine.
func (m *Manager) Devices() []api.TimeDevice {
	out := []api.TimeDevice{}
	add := func(kind api.TimeDeviceKind, path, format string, args ...any) {
		out = append(out, api.TimeDevice{Kind: kind, Path: path, Label: fmt.Sprintf(format, args...)})
	}
	read := func(path string) string {
		b, _ := os.ReadFile(path)
		return strings.TrimSpace(string(b))
	}
	consoles := strings.Fields(read(m.sys + "/class/tty/console/active"))
	ports, _ := filepath.Glob(m.sys + "/class/tty/tty*")
	for _, p := range ports {
		name := filepath.Base(p)
		if slices.Contains(consoles, name) {
			continue
		}
		usb := strings.HasPrefix(name, "ttyUSB") || strings.HasPrefix(name, "ttyACM")
		if !usb {
			// Linux makes some for ports that are not there. Those have no type.
			if t := read(p + "/type"); t == "" || t == "0" {
				continue
			}
			add(api.TimeDeviceKindGps, "/dev/"+name, "Serial port")
			continue
		}
		label := "USB device"
		if real, err := filepath.EvalSymlinks(p + "/device"); err == nil {
			// The USB device is one or two steps above its interface.
			for d, n := real, 0; n < 4; d, n = filepath.Dir(d), n+1 {
				if x := strings.TrimSpace(read(d+"/manufacturer") + " " + read(d+"/product")); x != "" {
					label = x
					break
				}
			}
		}
		add(api.TimeDeviceKindGps, stable(name), "%s", label)
	}
	pulses, _ := filepath.Glob(m.sys + "/class/pps/pps*")
	for _, p := range pulses {
		label := read(p + "/name")
		if at := read(p + "/path"); at != "" {
			label += " at " + at
		}
		add(api.TimeDeviceKindPulse, "/dev/"+filepath.Base(p), "%s", label)
	}
	clocks, _ := filepath.Glob(m.sys + "/class/ptp/ptp*")
	for _, p := range clocks {
		label := read(p + "/clock_name")
		if ports, _ := filepath.Glob(p + "/device/net/*"); len(ports) > 0 {
			label = "Network card " + filepath.Base(ports[0]) + ". Only right if something sets it"
		}
		add(api.TimeDeviceKindClock, "/dev/"+filepath.Base(p), "%s", label)
	}
	return out
}

// stable finds the name of a USB port that stays the same when others are
// plugged in.
func stable(name string) string {
	links, _ := filepath.Glob("/dev/serial/by-id/*")
	for _, l := range links {
		if real, err := filepath.EvalSymlinks(l); err == nil && filepath.Base(real) == name && !strings.ContainsAny(l, " \\") {
			return l
		}
	}
	return "/dev/" + name
}
