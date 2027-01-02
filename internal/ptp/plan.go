package ptp

import (
	"fmt"
	"math/bits"
	"strings"
)

// Files of the service.
const (
	RunDir = "/run/kvguard-ptp"
	// StatusFile has what the ports do, as a list of api.PtpPort.
	StatusFile = RunDir + "/status.json"
	// ClockFile tells the service how right the clock of the firewall is, as a Clock.
	ClockFile = RunDir + "/clock.json"
)

// Port is a use of PTP on an interface.
type Port struct {
	Interface string `json:"interface"`
	// Name is the time source, and Socket where chrony wants to hear what it says.
	// Both are empty on a port that gives the time.
	Name      string `json:"name,omitempty"`
	Socket    string `json:"socket,omitempty"`
	Domain    int    `json:"domain"`
	Transport string `json:"transport"` // ipv4, ipv6 or ethernet
	Neighbors bool   `json:"neighbors,omitempty"`
	PerSecond int    `json:"perSecond,omitempty"`
	Priority  int    `json:"priority,omitempty"`
}

func (p Port) client() bool { return p.Name != "" }

// job is how one port is done on this machine.
type job struct {
	Port
	hardware bool
	clock    int  // number of the clock of the card
	steer    bool // that clock follows the one of the firewall
	note     string
	fault    string // why it can't work
}

// decide says how each port stamps packets.
//
// Several ports can share the clock of a card, such as VLANs on the same port. Only one
// may set it. A client comes first, because it then needs its clock for the time of
// another network. What does not fit that uses stamps of the kernel, and those are
// always in the time of the firewall.
func decide(ports []Port, look func(string) (Stamps, error), broken map[string]bool) []job {
	jobs := make([]job, len(ports))
	owner := map[int]int{}
	stamps := make([]Stamps, len(ports))
	for n, p := range ports {
		j := job{Port: p}
		s, err := look(p.Interface)
		switch {
		case err != nil:
			j.fault = "the interface is not there"
		case s.Hardware && !broken[p.Interface]:
			j.hardware, j.clock = true, s.Clock
			if _, taken := owner[s.Clock]; p.client() && !taken {
				owner[s.Clock] = n
			}
		case !s.Software:
			j.fault = "the interface can't tell when a packet leaves"
		case s.Hardware:
			j.note = "time stamps of the network card did not work"
		default:
			j.note = "the network card has no time stamps"
		}
		jobs[n], stamps[n] = j, s
	}
	for n := range jobs {
		j := &jobs[n]
		if !j.hardware {
			continue
		}
		by, taken := owner[j.clock]
		switch {
		case !taken:
			owner[j.clock], j.steer = n, true
		case by == n || !jobs[by].client():
		case stamps[n].Software:
			j.hardware, j.clock = false, 0
			j.note = fmt.Sprintf("the time source %s uses the clock of this network card", jobs[by].Name)
		default:
			j.hardware, j.clock = false, 0
			j.note, j.fault = "", fmt.Sprintf("the time source %s uses the clock of this network card", jobs[by].Name)
		}
	}
	return jobs
}

// settings is the configuration file of ptp4l. Names of interfaces were checked.
func (j job) settings(dir string, n int) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	p("[global]\ndomainNumber %d\nuds_address %s/%d.ptp4l\nuds_ro_address %s/%d.look\nuds_file_mode 0600\nuds_ro_file_mode 0600", j.Domain, dir, n, dir, n)
	// Only changes of the state go to the log, not every message.
	p("use_syslog 0\nverbose 1\nlogging_level 5")
	p("network_transport %s", map[string]string{"ipv4": "UDPv4", "ipv6": "UDPv6", "ethernet": "L2"}[j.Transport])
	if j.Neighbors {
		p("delay_mechanism P2P")
	}
	if j.hardware {
		// Some cards need more than the 10 ms that are usual.
		p("time_stamping hardware\ntx_timestamp_timeout 50")
	} else {
		p("time_stamping software")
	}
	if j.client() {
		p("clientOnly 1")
		if j.hardware {
			p("step_threshold 0.0001")
		} else {
			// It only measures. chrony gets the result and sets the clock.
			p("clock_servo refclock_sock\nrefclock_sock_address %s/%d.sample\nsanity_freq_limit 0\nkernel_leap 0", dir, n)
		}
	} else {
		// A power of two, as its logarithm.
		every := 1 - bits.Len(uint(max(j.PerSecond, 1)))
		p("serverOnly 1\npriority1 %d\nlogSyncInterval %d\nlogMinDelayReqInterval %d", j.Priority, every, every)
		if !j.hardware {
			p("free_running 1")
		}
	}
	p("[%s]", j.Interface)
	return b.String()
}
