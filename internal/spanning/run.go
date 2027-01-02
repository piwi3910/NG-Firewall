package spanning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	// every is how soon a new port gets its settings. It forwards after 3 seconds at the
	// earliest, so never without them.
	every = 2 * time.Second
	// shutFor is how long BPDU guard keeps a port down.
	shutFor = 5 * time.Minute
	// Kinds of spanning tree in the kernel, as in stp_state.
	kernelTree, otherTree = "1", "2"
)

// service looks after all bridges.
type service struct {
	bridges            []Bridge
	programs, run, sys string
	// call runs a program and returns what it prints.
	call    func(name string, args ...string) ([]byte, error)
	now     func() time.Time
	shutFor time.Duration
	// shut are the ports that BPDU guard shut down, with the time.
	shut map[string]time.Time
	// before is the last state of each bridge, to tell what changed.
	before map[string]api.SpanningTreeStatus
	// refused are the bridges that the kernel keeps to itself, by number, so that it is not
	// asked again and again: each time the ports start from nothing.
	refused map[string]string
}

// The model of the configuration has these too, but this program must not contain it. It takes
// a third of a second to start, and seconds when packets in a loop keep all processors busy.
func ptr[T any](v T) *T { return &v }

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

func call(name string, args ...string) ([]byte, error) {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, name, args...)
	var said bytes.Buffer
	cmd.Stderr = &said
	out, err := cmd.Output()
	if text := strings.TrimSpace(said.String()); err != nil && text != "" {
		err = errors.New(text)
	}
	return out, err
}

// Run does what the file says until ctx ends, and reads it again whenever again tells.
func Run(ctx context.Context, file string, again <-chan os.Signal) error {
	programs := os.Getenv("KVGUARD_STP_PROGRAMS") // for tests
	if programs == "" {
		programs = "/usr/lib/kvguard"
	}
	s := &service{programs: programs, run: RunDir, sys: "/sys/class/net", call: call, now: time.Now, shutFor: shutFor,
		shut: map[string]time.Time{}, before: map[string]api.SpanningTreeStatus{}, refused: map[string]string{}}
	if d, err := time.ParseDuration(os.Getenv("KVGUARD_STP_SHUT")); err == nil {
		s.shutFor = d // for tests
	}
	if err := s.load(file); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(s.run, "bridges"), 0o755); err != nil {
		return err
	}
	if b, err := os.ReadFile(s.path("shut.json")); err == nil {
		_ = json.Unmarshal(b, &s.shut)
	}
	mstpd, err := s.daemon()
	if err != nil {
		return err
	}
	s.forget()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		s.look()
		select {
		case <-ctx.Done():
			if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
				s.bridges = nil // no bridge has a spanning tree any more
				s.forget()
				_ = mstpd.Kill()
				_ = os.Remove(s.path(pidFile))
			}
			_ = os.Remove(s.path("status.json"))
			return nil
		case <-again:
			if err := s.load(file); err != nil {
				fmt.Println(err)
				continue
			}
			s.forget()
		case <-tick.C:
		}
		if !isMstpd(mstpd.Pid) {
			return errors.New("mstpd ended")
		}
	}
}

// pidFile has the number of the mstpd that runs.
const pidFile = "daemon.pid"

func isMstpd(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return err == nil && strings.TrimSpace(string(b)) == "mstpd"
}

// daemon returns the mstpd that runs, or starts one. A new one starts all ports from nothing,
// which stops the traffic for a moment. So it goes on when this program ends, and an update
// that replaces this program finds it again. A new mstpd itself comes with the next restart.
func (s *service) daemon() (*os.Process, error) {
	answers := func() error {
		_, err := s.mstpctl("debuglevel", "1")
		return err
	}
	if b, err := os.ReadFile(s.path(pidFile)); err == nil {
		if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 && isMstpd(pid) {
			p, err := os.FindProcess(pid)
			if err != nil {
				return nil, err
			}
			if answers() == nil {
				return p, nil
			}
			// Asked to end, it would shut all ports. Killed, it leaves them as they are.
			_ = p.Kill()
		}
	}
	cmd := exec.Command(filepath.Join(s.programs, "mstpd"), "-d", "-v", "1")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	if err := os.WriteFile(s.path(pidFile), []byte(strconv.Itoa(cmd.Process.Pid)), 0o644); err != nil {
		_ = cmd.Process.Kill()
		return nil, err
	}
	for n := 0; ; n++ {
		err := answers()
		if err == nil {
			return cmd.Process, nil
		}
		if n == 50 {
			_ = cmd.Process.Kill()
			return nil, fmt.Errorf("mstpd does not answer: %w", err)
		}
		select {
		case err := <-ended:
			return nil, fmt.Errorf("mstpd ended: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (s *service) path(name string) string { return filepath.Join(s.run, name) }

func (s *service) load(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var l []Bridge
	if err := json.Unmarshal(b, &l); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	s.bridges = l
	return nil
}

func (s *service) mstpctl(args ...string) ([]byte, error) {
	return s.call(filepath.Join(s.programs, "mstpctl"), args...)
}

// of reads something about an interface from the kernel.
func (s *service) of(iface, what string) string {
	b, _ := os.ReadFile(filepath.Join(s.sys, iface, what))
	return strings.TrimSpace(string(b))
}

// forget ends the spanning tree of bridges that have none in the configuration any more.
func (s *service) forget() {
	known := map[string]bool{}
	for _, e := range entries(s.path("bridges")) {
		known[e] = true
	}
	for b := range s.refused {
		known[b] = true
	}
	for _, b := range s.bridges {
		delete(known, b.Name)
	}
	for b := range known {
		if s.of(b, "bridge/stp_state") != "" {
			// A change of the tree can have left the time at a few seconds.
			if _, err := s.call("ip", "link", "set", b, "type", "bridge", "stp_state", "0", "ageing_time", "30000"); err != nil {
				fmt.Printf("%s: %v\n", b, err)
				continue
			}
			_, _ = s.mstpctl("delbridge", b)
			for _, p := range entries(filepath.Join(s.sys, b, "brif")) {
				s.raise(p)
			}
			fmt.Printf("%s: no spanning tree any more\n", b)
		}
		_ = os.Remove(s.path("bridges/" + b))
		delete(s.refused, b)
		delete(s.before, b)
	}
}

func entries(dir string) []string {
	l, _ := os.ReadDir(dir)
	var out []string
	for _, e := range l {
		out = append(out, e.Name())
	}
	return out
}

// raise lets a port work again that BPDU guard shut down.
func (s *service) raise(port string) {
	if _, ok := s.shut[port]; !ok {
		return
	}
	if _, err := s.call("ip", "link", "set", port, "up"); err != nil {
		fmt.Printf("%s: %v\n", port, err)
	}
	delete(s.shut, port)
}

// look brings all bridges in order and writes down how they are.
func (s *service) look() {
	status := []api.SpanningTreeStatus{}
	here := map[string]bool{}
	for _, b := range s.bridges {
		if s.of(b.Name, "bridge/stp_state") == "" {
			continue // not made yet
		}
		x, err := s.keep(b)
		if err != nil {
			why := err.Error()
			x = api.SpanningTreeStatus{Bridge: b.Name, Protocol: api.SpanningTreeStatusProtocol(b.Protocol), Ports: []api.SpanningTreePort{}, Error: &why}
		}
		s.tell(x)
		s.before[b.Name] = x
		status = append(status, x)
		for _, p := range entries(filepath.Join(s.sys, b.Name, "brif")) {
			here[p] = true
		}
	}
	maps.DeleteFunc(s.shut, func(p string, _ time.Time) bool { return !here[p] })
	save(s.path("shut.json"), s.shut)
	save(s.path("status.json"), status)
}

func save(file string, v any) {
	b, err := json.Marshal(v)
	if err == nil {
		if err = os.WriteFile(file+".new", b, 0o644); err == nil {
			err = os.Rename(file+".new", file)
		}
	}
	if err != nil {
		fmt.Println(err)
	}
}

// keep gives a bridge and its ports their settings where they differ, and tells how it is.
func (s *service) keep(b Bridge) (api.SpanningTreeStatus, error) {
	if err := s.take(b); err != nil {
		return api.SpanningTreeStatus{}, err
	}
	if s.refused[b.Name] != "" {
		return s.byKernel(b), nil
	}
	var bridges, ports []map[string]string
	if err := s.ask(&bridges, "showbridge", b.Name); err != nil {
		return api.SpanningTreeStatus{}, err
	}
	if len(bridges) != 1 {
		return api.SpanningTreeStatus{}, errors.New("mstpd does not know this bridge")
	}
	var err error
	set := func(now, want, command string, args ...string) {
		if now != want {
			_, e := s.mstpctl(append([]string{command, b.Name}, args...)...)
			err = errors.Join(err, e)
		}
	}
	now := bridges[0]
	set(now["force-protocol-version"], b.Protocol, "setforcevers", b.Protocol)
	priority := b.Priority / 4096
	set(before(now["bridge-id"]), fmt.Sprintf("%X", priority), "settreeprio", "0", strconv.Itoa(priority))
	if err := s.ask(&ports, "showportdetail", b.Name); err != nil && len(entries(filepath.Join(s.sys, b.Name, "brif"))) > 0 {
		return api.SpanningTreeStatus{}, err
	}
	out := describe(b, now, s.now())
	for _, p := range ports {
		name := p["port"]
		want := b.port(name)
		for _, x := range []struct {
			now, command string
			want         bool
		}{
			{"admin-edge-port", "setportadminedge", want.Edge},
			{"bpdu-guard-port", "setbpduguard", want.Guard},
			{"restricted-role", "setportrestrrole", want.NoRoot},
			{"bpdu-filter-port", "setportbpdufilter", want.Silent},
		} {
			word := map[bool]string{true: "yes", false: "no"}[x.want]
			set(p[x.now], word, x.command, name, word)
			if x.now == "bpdu-filter-port" && p[x.now] != word {
				set("", word, "setportdonttxmt", name, word)
			}
		}
		out.Ports = append(out.Ports, s.guard(b, p))
	}
	slices.SortFunc(out.Ports, func(a, b api.SpanningTreePort) int { return strings.Compare(a.Name, b.Name) })
	if err != nil {
		out.Error = ptr(err.Error())
	}
	return out, nil
}

// port is what the configuration says about a port. The others belong to containers and
// virtual machines: they forward at once, and may not take part in the tree.
func (b Bridge) port(name string) Port {
	for _, p := range b.Ports {
		// An access point has a port more for each client with four addresses.
		if p.Name == name || strings.HasPrefix(name, p.Name+".sta") {
			return p
		}
	}
	return Port{Name: name, Edge: true, Guard: true}
}

// take makes the kernel leave the tree of a bridge to mstpd.
func (s *service) take(b Bridge) error {
	number := s.of(b.Name, "ifindex")
	if s.refused[b.Name] != number {
		delete(s.refused, b.Name)
	}
	if s.refused[b.Name] != "" && s.of(b.Name, "bridge/stp_state") == kernelTree {
		return nil
	}
	if s.of(b.Name, "bridge/stp_state") == kernelTree {
		// From a version before this service, or refused before it started again. Taking it
		// over now would stop the traffic.
		s.refused[b.Name] = number
		return nil
	}
	if s.of(b.Name, "bridge/stp_state") != otherTree {
		if err := os.WriteFile(s.path("bridges/"+b.Name), nil, 0o644); err != nil {
			return err
		}
		for _, state := range []string{"0", "1"} {
			if _, err := s.call("ip", "link", "set", b.Name, "type", "bridge", "stp_state", state); err != nil {
				return err
			}
		}
		if s.of(b.Name, "bridge/stp_state") != otherTree {
			// Rather the slow protocol than none. It gets the shortest times that the standard allows.
			s.refused[b.Name] = number
			_, err := s.call("ip", "link", "set", b.Name, "type", "bridge", "forward_delay", "400", "hello_time", "100", "max_age", "600", "priority", strconv.Itoa(b.Priority))
			// A port that forwards already goes on until a BPDU arrives. When packets go round,
			// they can crowd out the BPDUs, so all ports start again, closed.
			up := slices.DeleteFunc(entries(filepath.Join(s.sys, b.Name, "brif")), func(p string) bool { return !s.up(p) })
			for _, state := range []string{"down", "up"} {
				for _, p := range up {
					_, e := s.call("ip", "link", "set", p, state)
					err = errors.Join(err, e)
				}
			}
			return err
		}
	}
	var l []map[string]string
	if err := s.ask(&l, "showbridge", b.Name); err == nil && len(l) == 1 {
		return nil
	}
	_, err := s.mstpctl("addbridge", b.Name)
	return err
}

func (s *service) ask(to *[]map[string]string, args ...string) error {
	b, err := s.mstpctl(append([]string{"-f", "json"}, args...)...)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, to)
}

// guard keeps a port down for a while after BPDU guard shut it, and describes the port.
func (s *service) guard(b Bridge, p map[string]string) api.SpanningTreePort {
	out := port(p)
	since, was := s.shut[out.Name]
	tripped := p["bpdu-guard-error"] == "yes"
	down := !s.up(out.Name)
	switch {
	case !was && tripped && down:
		s.shut[out.Name] = s.now()
		since, was = s.shut[out.Name], true
		fmt.Printf("%s: BPDU guard shut down port %s, because another bridge is there\n", b.Name, out.Name)
	case was && (!down || b.port(out.Name).Off):
		delete(s.shut, out.Name) // somebody else raised it, or keeps it down
		was = false
	case was && (s.now().Sub(since) >= s.shutFor || !b.port(out.Name).Guard):
		fmt.Printf("%s: port %s gets another try after BPDU guard\n", b.Name, out.Name)
		s.raise(out.Name)
		was = false
	}
	if was {
		out.State = api.SpanningTreePortStateGuarded
		out.Until = ptr(since.Add(s.shutFor).UTC().Truncate(time.Second))
	}
	return out
}

// up tells whether a port is turned on, with a cable or not.
func (s *service) up(port string) bool {
	flags, err := strconv.ParseUint(strings.TrimPrefix(s.of(port, "flags"), "0x"), 16, 32)
	return err != nil || flags&1 != 0
}

func before(id string) string { a, _, _ := strings.Cut(id, "."); return a }

// bridgeID turns 8.001.00:11:22:33:44:55 into 32769/00:11:22:33:44:55.
func bridgeID(s string) *string {
	l := strings.SplitN(s, ".", 3)
	if len(l) != 3 {
		return nil
	}
	a, err1 := strconv.ParseInt(l[0], 16, 32)
	b, err2 := strconv.ParseInt(l[1], 16, 32)
	if err1 != nil || err2 != nil {
		return nil
	}
	return ptr(fmt.Sprintf("%d/%s", a*4096+b, strings.ToLower(l[2])))
}

func describe(b Bridge, now map[string]string, at time.Time) api.SpanningTreeStatus {
	out := api.SpanningTreeStatus{Bridge: b.Name, Protocol: api.SpanningTreeStatusProtocol(b.Protocol), BridgeId: bridgeID(now["bridge-id"]), RootId: bridgeID(now["designated-root"]),
		Root: now["bridge-id"] == now["designated-root"], RootCost: number(now["path-cost"]), TopologyChanges: number(now["topology-change-count"]), Ports: []api.SpanningTreePort{}}
	if port, _, _ := strings.Cut(now["root-port"], " "); port != "" {
		out.RootPort = &port
	}
	if n := number(now["time-since-topology-change"]); n != nil && value(out.TopologyChanges) > 0 {
		out.LastChange = ptr(at.Add(-time.Duration(*n) * time.Second).UTC().Truncate(time.Second))
		// Of the last two, the first is the newest.
		for _, k := range []string{"topology-change-port", "last-topology-change-port"} {
			if p := now[k]; p != "" && p != "None" && out.LastChangePort == nil {
				out.LastChangePort = &p
			}
		}
	}
	return out
}

func number(s string) *int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return &n
}

func count(s string) *int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func port(p map[string]string) api.SpanningTreePort {
	out := api.SpanningTreePort{Name: p["port"], Role: api.SpanningTreePortRole(strings.ToLower(p["role"])), State: api.SpanningTreePortState(p["state"]), Edge: p["oper-edge-port"] == "yes",
		Cost: number(p["external-port-cost"]), BpdusReceived: count(p["num-rx-bpdu"]), BpdusSent: count(p["num-tx-bpdu"])}
	if !out.Role.Valid() || p["enabled"] != "yes" {
		out.Role, out.State, out.Edge = api.SpanningTreePortRoleDisabled, api.SpanningTreePortStateDisabled, false
	}
	if !out.State.Valid() {
		out.State = api.SpanningTreePortStateDiscarding
	}
	if out.Role != api.SpanningTreePortRoleDisabled {
		out.DesignatedBridge = bridgeID(p["designated-bridge"])
		if !out.Edge {
			out.Neighbor = ptr(map[bool]api.SpanningTreePortNeighbor{true: api.SpanningTreePortNeighborRstp, false: api.SpanningTreePortNeighborStp}[p["send-rstp"] == "yes"])
		}
	}
	return out
}

// byKernel describes a bridge whose tree the kernel makes itself.
func (s *service) byKernel(b Bridge) api.SpanningTreeStatus {
	out := api.SpanningTreeStatus{Bridge: b.Name, Protocol: api.SpanningTreeStatusProtocolStp, Ports: []api.SpanningTreePort{},
		Error: ptr("This bridge uses STP of the kernel until the firewall restarts. STP takes seconds for a change and has no guards")}
	root := s.of(b.Name, "bridge/root_id")
	out.Root = root == s.of(b.Name, "bridge/bridge_id")
	for _, p := range entries(filepath.Join(s.sys, b.Name, "brif")) {
		x := api.SpanningTreePort{Name: p, Role: api.SpanningTreePortRoleDesignated, State: api.SpanningTreePortStateDiscarding, Cost: number(s.of(p, "brport/path_cost"))}
		switch s.of(p, "brport/state") {
		case "0":
			x.Role, x.State = api.SpanningTreePortRoleDisabled, api.SpanningTreePortStateDisabled
		case "2":
			x.State = api.SpanningTreePortStateLearning
		case "3":
			x.State = api.SpanningTreePortStateForwarding
		case "4":
			x.Role = api.SpanningTreePortRoleAlternate
		}
		if x.State != api.SpanningTreePortStateDisabled && s.of(p, "brport/port_no") == "0x"+strconv.FormatUint(rootPort(s.of(b.Name, "bridge/root_port")), 16) {
			x.Role, out.RootPort = api.SpanningTreePortRoleRoot, ptr(p)
		}
		out.Ports = append(out.Ports, x)
	}
	return out
}

func rootPort(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 32)
	return n
}

// tell writes to the log what changed.
func (s *service) tell(x api.SpanningTreeStatus) {
	was, known := s.before[x.Bridge]
	if e := value(x.Error); e != "" && e != value(was.Error) {
		fmt.Printf("%s: %s\n", x.Bridge, e)
	}
	if r := value(x.RootId); r != "" && (!known || r != value(was.RootId)) {
		if x.Root {
			fmt.Printf("%s: this firewall is the root bridge\n", x.Bridge)
		} else {
			fmt.Printf("%s: the root bridge is %s, through port %s\n", x.Bridge, r, value(x.RootPort))
		}
	}
	for _, p := range x.Ports {
		n := slices.IndexFunc(was.Ports, func(o api.SpanningTreePort) bool { return o.Name == p.Name })
		if n < 0 || was.Ports[n].Role != p.Role || was.Ports[n].State != p.State {
			fmt.Printf("%s: port %s is %s, %s\n", x.Bridge, p.Name, p.Role, p.State)
		}
	}
}
