// Package cluster makes two firewalls act as one.
//
// The Agent runs as a service of its own. It talks to the other member all
// the time, decides which of them serves what, and moves addresses, routes and
// connections. It goes on when the control service is down.
//
// The Manager is part of the control service. It keeps the configuration and
// other state the same on both members.
package cluster

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	beatEvery = 200 * time.Millisecond
	// silence is after how long without a sign of life the other member counts
	// as down.
	silence = time.Second
	// listenFirst is how long a member that starts looks for the other one.
	listenFirst = 3 * time.Second
	// answerFirst is how long it waits when it hears the other one, which has to
	// hear it too before the two can agree.
	answerFirst = 10 * time.Second
	// settle is how long a member must be back before it takes work back. The
	// connections of the other one have to arrive first.
	settle = 30 * time.Second
	// checkEvery is how often routes are compared with those in the kernel.
	checkEvery = 5 * time.Second

	stateFile   = "cluster.json"
	standbyFile = "cluster-standby"
)

func port(n int) string { return strconv.Itoa(n) }

// State is what the Agent tells the Manager.
type State struct {
	Self    int `json:"self"` // number of this member, or -1 when it was removed
	Holds   []bool
	Serves  []string // interfaces and single addresses
	Standby bool
	Failed  []string // ports without a connection
	Other   bool     // the other member is alive
	// OtherServes and so on say the same about the other member.
	OtherServes  []string
	OtherStandby bool
	Placed       []address
}

// Agent moves the work between members.
type Agent struct {
	Plan string // file
	Key  string // file
	Run  string // directory for the state

	id     *peer.Identity
	radio  *radio
	run    string
	began  time.Time // looking for the other member
	speaks bool      // sent something since it is a member
	settle time.Duration

	plan     render.ClusterPlan
	planned  time.Time // of the file
	self     int
	holds    []bool
	now      placement
	failed   []string // ports without a connection, see look
	dead     bool     // no port has one, nor the cable
	written  State
	checked  time.Time
	again    []time.Time // when to announce the addresses again
	linked   string      // the cable with linkName
	stranger string      // run of a firewall that is no longer a member
	removed  bool        // the other member says that we were removed
	cut      bool        // see view
	conntrak *tracker

	other struct {
		run    string
		old    map[string]bool // earlier runs, which must not come back
		number uint64
		last   time.Time
		since  time.Time // in touch without a break
		view   view
	}
}

// Loop works until ctx ends, and then hands over.
func (a *Agent) Loop(ctx context.Context) error {
	// conntrackd ends with the thread that started it.
	runtime.LockOSThread()
	var err error
	if a.id, err = peer.Load(a.Key); err != nil {
		return err
	}
	if a.radio, err = newRadio(); err != nil {
		return err
	}
	defer a.radio.close()
	a.run, a.began, a.settle, a.self = rand.Text(), time.Now(), settle, -1
	if s := os.Getenv("KVGUARD_CLUSTER_SETTLE"); s != "" { // for tests
		if a.settle, err = time.ParseDuration(s); err != nil {
			return err
		}
	}
	a.other.old = map[string]bool{}
	a.conntrak = &tracker{dir: a.Run}
	// What an earlier run left behind is taken over or removed.
	var left State
	if store.ReadJSON(filepath.Join(a.Run, stateFile), &left) == nil {
		a.now.addresses = map[address]bool{}
		for _, x := range left.Placed {
			a.now.addresses[x] = true
		}
	}
	t := time.NewTicker(beatEvery)
	defer t.Stop()
	for {
		if err := a.read(); err != nil {
			slog.Error("the plan of the cluster is not readable", "error", err)
		}
		if a.plan.Link != "" {
			a.step(ctx)
		}
		select {
		case <-ctx.Done():
			a.leave()
			return nil
		case p := <-a.radio.In:
			a.hear(p)
		case <-t.C:
		}
		a.look()
		a.beat(false)
	}
}

// look finds the ports without a connection, and then hears all that came
// meanwhile. The kernel answers late while it is busy with interfaces, which
// must not make the other member look silent.
func (a *Agent) look() {
	up := map[string]bool{a.plan.Link: running(a.plan.Link)}
	a.failed, a.dead = []string{}, true
	for _, m := range a.plan.Members {
		for _, p := range m.Ports {
			if _, done := up[p]; !done {
				if up[p] = running(p); !up[p] {
					a.failed = append(a.failed, p)
				}
			}
		}
	}
	for _, ok := range up {
		a.dead = a.dead && !ok
	}
	for {
		select {
		case p, ok := <-a.radio.In:
			if !ok {
				return
			}
			a.hear(p)
		default:
			return
		}
	}
}

func running(name string) bool {
	i, err := net.InterfaceByName(name)
	return err == nil && i.Flags&net.FlagRunning != 0
}

// read loads the plan when it changed.
func (a *Agent) read() error {
	st, err := os.Stat(a.Plan)
	if err != nil || st.ModTime().Equal(a.planned) {
		if errors.Is(err, os.ErrNotExist) && a.plan.Link == "" {
			return nil // the control service writes it before it starts us
		}
		return err
	}
	var p render.ClusterPlan
	if err := store.ReadJSON(a.Plan, &p); err != nil {
		return err
	}
	a.planned = st.ModTime()
	old := a.plan
	a.plan = p
	self := slices.IndexFunc(p.Members, func(m render.ClusterMember) bool { return m.Key == a.id.Fingerprint })
	if self != a.self || len(p.Members) != len(old.Members) {
		alone := len(old.Members) == 1 && a.self == 0 && a.holds[0]
		joined := a.self < 0 && self >= 0
		a.holds = make([]bool, len(p.Members))
		if alone && self >= 0 {
			for s := range a.holds { // it goes on with all of the work
				a.holds[s] = true
			}
		}
		a.self = self
		a.removed = false
		if joined {
			a.speaks = false
		}
		if len(p.Members) == 1 && self == 0 {
			// Alone, there is nobody to wait for.
			a.began, a.speaks = time.Now().Add(-listenFirst), true
		}
	}
	if old.Link != p.Link || !reflect.DeepEqual(old.Ifaces, p.Ifaces) {
		a.checked = time.Time{}
	}
	return nil
}

func (a *Agent) alive() bool {
	return len(a.plan.Members) > 1 && a.other.run != "" && time.Since(a.other.last) < silence
}

// starting reports whether this member still looks for the other one.
func (a *Agent) starting() bool {
	if !a.speaks {
		return true
	}
	t := time.Since(a.began)
	return t < listenFirst || t < answerFirst && a.other.run != "" && a.other.last.IsZero()
}

func (a *Agent) hear(p packet) {
	if a.plan.Secret == "" {
		return
	}
	b, err := unseal(p.data, a.plan.Secret)
	if err != nil || b.Key == a.id.Fingerprint {
		return
	}
	member := slices.ContainsFunc(a.plan.Members, func(m render.ClusterMember) bool { return m.Key == b.Key })
	if !member {
		// It was removed and may not know. The answer lists the members.
		a.stranger = b.Run
		return
	}
	if b.Heard != a.run {
		// It does not hear us yet. Remember who it is, so it gets an answer.
		if !a.other.old[b.Run] && b.Run != a.other.run && !a.alive() {
			a.meet(b.Run)
		}
		return
	}
	if b.Run != a.other.run {
		if a.other.old[b.Run] {
			return
		}
		a.meet(b.Run)
	}
	if b.Number <= a.other.number {
		return // the same message on another interface
	}
	a.other.number = b.Number
	// This member may have missed its removal, for example while it was off.
	a.removed = !slices.Contains(b.Members, a.id.Fingerprint)
	if b.Leaving || len(b.View.Holds) != len(a.plan.Members) || len(b.View.Failed) != len(a.plan.Members) {
		if b.Leaving {
			a.other.last = time.Time{}
		}
		return
	}
	if p.at.Sub(a.other.last) > silence {
		a.other.since = p.at
		slog.Info("the other member is there")
		a.conntrak.resync()
		// While the two could not hear each other, that one may have announced
		// addresses that stay here. The neighbours have to learn that.
		a.announceAgain()
	}
	a.other.last, a.other.view = p.at, b.View
}

func (a *Agent) meet(run string) {
	if a.other.run != "" {
		a.other.old[a.other.run] = true
	}
	a.other.run, a.other.number, a.other.last = run, 0, time.Time{}
}

func (a *Agent) view() view {
	if a.alive() {
		both := false
		for s, h := range a.other.view.Holds {
			both = both || h && s < len(a.holds) && a.holds[s]
		}
		a.cut = a.cut && both
	} else if len(a.plan.Members) > 1 {
		a.cut = a.cut || a.dead
	}
	_, err := os.Stat(filepath.Join(a.Run, standbyFile))
	return view{
		Holds: a.holds, Failed: failed(a.plan, func(p string) bool { return !slices.Contains(a.failed, p) }),
		Standby: err == nil, Cut: a.cut, Knows: a.conntrak.knows(), Settled: a.alive() && time.Since(a.other.since) > a.settle && a.conntrak.knows(),
	}
}

// beat gives the radio the news. With now, they go out at once.
func (a *Agent) beat(now bool) { a.say(now, false) }

func (a *Agent) say(now, leaving bool) {
	if a.self < 0 {
		a.radio.quiet()
		return
	}
	if !a.speaks && a.radio.ready() {
		// The first step can take seconds on a busy machine. Nobody can answer
		// before this.
		a.speaks, a.began = true, time.Now()
	}
	b := beat{Key: a.id.Fingerprint, Run: a.run, Heard: a.other.run, Leaving: leaving, View: a.view()}
	if b.Heard == "" {
		b.Heard = a.stranger
	}
	for _, m := range a.plan.Members {
		b.Members = append(b.Members, m.Key)
	}
	a.radio.say(b, a.plan.Secret, append([]string{a.plan.Link}, a.plan.Heartbeat...), now)
}

// step decides and puts the decision in force.
func (a *Agent) step(ctx context.Context) {
	a.look()
	me := a.view()
	var other *view
	who := -1
	if a.alive() {
		other, who = &a.other.view, 1-a.self
	}
	waits := a.self >= 0 && !a.removed && other == nil && a.starting()
	next := make([]bool, len(a.plan.Members))
	if a.self >= 0 && !a.removed && !waits {
		next = decide(a.self, me, other, a.plan.Failback)
	}
	takes := false
	for s := range next {
		takes = takes || next[s] && !a.holds[s]
	}
	changed := !slices.Equal(next, a.holds)
	if changed {
		slog.Info("the work of this member changes", "before", a.holds, "now", next, "other", other != nil)
	}
	if a.self >= 0 {
		if time.Since(a.checked) > checkEvery {
			a.link()
		}
		a.conntrak.run(ctx, a.plan, a.self)
	}
	if waits {
		// An earlier run may have left addresses that are still right.
		if time.Since(a.checked) > checkEvery {
			a.checked = time.Now()
		}
		return
	}
	if takes {
		// Before the addresses, or packets of known connections find nothing.
		a.conntrak.takeOver()
	}
	// With one share for each member, an equal count means nothing is left.
	if a.self < 0 || !slices.Contains(next, false) {
		who = -1
	}
	want := placement{addresses: map[address]bool{}, routes: map[string]string{}, serves: []string{}}
	if a.self >= 0 && !a.removed {
		want = place(a.plan, a.self, next, who)
	}
	if a.now.addresses == nil {
		a.now.addresses = map[address]bool{}
	}
	lost, extra := compare(a.plan, want)
	for _, x := range lost {
		if a.now.addresses[x] {
			slog.Warn("an address was gone and is put back", "address", x.Address, "interface", x.Dev)
			delete(a.now.addresses, x)
		}
	}
	for _, x := range extra {
		a.now.addresses[x] = true // so that it is taken away
	}
	moved := false
	if !reflect.DeepEqual(want.addresses, a.now.addresses) || !reflect.DeepEqual(want.routes, a.now.routes) || time.Since(a.checked) > checkEvery && !routesThere(want) {
		var fresh []address
		for x := range want.addresses {
			if !a.now.addresses[x] {
				fresh = append(fresh, x)
			}
		}
		if givesUp(a.now, want) {
			a.conntrak.hush()
		}
		batch(commands(a.now, want))
		moved = !reflect.DeepEqual(want.addresses, a.now.addresses)
		a.now = want
		if len(fresh) > 0 {
			announce(fresh)
			a.announceAgain()
		}
	}
	if time.Since(a.checked) > checkEvery {
		a.checked = time.Now()
	}
	if len(a.again) > 0 && time.Now().After(a.again[0]) {
		a.again = a.again[1:]
		announce(slices.Collect(maps.Keys(a.now.addresses)))
	}
	a.holds = next
	if changed {
		a.beat(true) // the other one waits for this
	}
	a.tell(want, me)
	if moved {
		forget(a.plan, want)
	}
}

// announceAgain has step announce the addresses that are here then some more
// times. One message can get lost.
func (a *Agent) announceAgain() {
	n := time.Now()
	a.again = []time.Time{n.Add(500 * time.Millisecond), n.Add(2 * time.Second), n.Add(6 * time.Second)}
}

// link gives the cable its addresses, and a VLAN for each interface.
func (a *Agent) link() {
	near := near6(a.self) + "/64"
	cmds := []string{
		"link set " + a.plan.Link + " up",
		"addr replace " + link4(a.self).String() + "/30 dev " + a.plan.Link,
		"addr replace " + link6(a.self).String() + "/64 dev " + a.plan.Link + " nodad",
	}
	if a.linked != a.plan.Link {
		a.linked = a.plan.Link
		cmds = append(cmds, "link property del dev "+linkName+" altname "+linkName, "link property add dev "+a.linked+" altname "+linkName)
	}
	// The numbers change when members are removed.
	cmds = append(cmds, "addr del "+link4(1-a.self).String()+"/30 dev "+a.plan.Link, "addr del "+link6(1-a.self).String()+"/64 dev "+a.plan.Link)
	want := map[string]bool{}
	for _, i := range a.plan.Ifaces {
		d := render.ClusterDevice(i.Via)
		want[d] = true
		if _, err := net.InterfaceByName(d); err != nil {
			cmds = append(cmds, "link add link "+a.plan.Link+" name "+d+" type vlan id "+strconv.Itoa(i.Via))
		}
		cmds = append(cmds, "link set "+d+" up", "addr replace "+near+" dev "+d+" nodad", "addr del "+near6(1-a.self)+"/64 dev "+d)
	}
	for _, b := range a.plan.Bridges {
		cmds = append(cmds, "link set "+b+" type bridge stp_state 1 forward_delay 400 hello_time 100 max_age 600")
	}
	all, _ := net.Interfaces()
	for _, i := range all {
		if strings.HasPrefix(i.Name, model.ClusterDevice) && !want[i.Name] {
			cmds = append(cmds, "link del "+i.Name)
		}
	}
	batch(cmds)
}

// leave hands over everything, because this service stops.
func (a *Agent) leave() {
	if a.plan.Link == "" {
		return
	}
	a.holds = make([]bool, len(a.plan.Members))
	if a.alive() {
		a.conntrak.hush()
		batch(commands(a.now, placement{}))
		a.now = placement{}
	}
	if _, err := os.Stat(a.Plan); errors.Is(err, os.ErrNotExist) {
		// The cluster ended. The addresses belong to the network service now.
		cmds := []string{"link property del dev " + linkName + " altname " + linkName}
		for i := range 2 {
			cmds = append(cmds, "addr del "+link4(i).String()+"/30 dev "+a.plan.Link, "addr del "+link6(i).String()+"/64 dev "+a.plan.Link)
		}
		for _, i := range a.plan.Ifaces {
			cmds = append(cmds, "link del "+render.ClusterDevice(i.Via))
		}
		for _, b := range a.plan.Bridges {
			cmds = append(cmds, "link set "+b+" type bridge stp_state 0")
		}
		batch(cmds)
		for _, fam := range []string{"-4", "-6"} { // not possible in a batch
			_ = exec.Command("ip", fam, "route", "flush", "table", "all", "proto", protocol).Run()
		}
	}
	// Without another member the addresses stay, so that a restart of this
	// service is not noticed.
	a.say(true, true)
	a.say(true, true)
	a.conntrak.stop()
	a.tell(a.now, a.view())
}

func (a *Agent) tell(p placement, me view) {
	s := State{Self: a.self, Holds: a.holds, Serves: p.serves, Standby: me.Standby, Failed: a.failed, Other: a.alive(), Placed: []address{}, OtherServes: []string{}}
	if a.removed {
		s.Self = -1
	}
	for x := range p.addresses {
		s.Placed = append(s.Placed, x)
	}
	slices.SortFunc(s.Placed, func(a, b address) int { return strings.Compare(a.Dev+a.Address, b.Dev+b.Address) })
	if s.Other && a.self >= 0 {
		s.OtherServes, s.OtherStandby = place(a.plan, 1-a.self, a.other.view.Holds, -1).serves, a.other.view.Standby
	}
	if reflect.DeepEqual(s, a.written) {
		return
	}
	if err := errors.Join(os.MkdirAll(a.Run, 0o755), store.WriteJSON(filepath.Join(a.Run, stateFile), s)); err != nil {
		slog.Error("cannot write the state of the cluster", "error", err)
		return
	}
	a.written = s
}

// batch runs commands of ip. Some may fail, such as removing what is gone.
func batch(cmds []string) {
	if len(cmds) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "ip", "-force", "-batch", "-")
	c.Stdin = strings.NewReader(strings.Join(cmds, "\n") + "\n")
	if out, err := c.CombinedOutput(); err != nil {
		slog.Debug("some network commands had no effect", "output", string(out))
	}
}

// routesThere reports whether the kernel has as many of our routes as p.
func routesThere(p placement) bool {
	n := 0
	for _, fam := range []string{"-4", "-6"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, "ip", "-j", fam, "route", "show", "table", "all", "proto", protocol).Output()
		cancel()
		var rs []json.RawMessage
		if err != nil || json.Unmarshal(out, &rs) != nil {
			return true // no answer is no reason to change something
		}
		n += len(rs)
	}
	return n == len(p.routes)
}
