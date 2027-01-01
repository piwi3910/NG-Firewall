package ptp

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestJudge(t *testing.T) {
	// As an Intel X710, a virtual cable, a bridge and a card that only knows PTP version 1 answer.
	for name, x := range map[string]struct {
		stamps        uint32
		clock         int32
		send, receive uint32
		want          Stamps
	}{
		"card":    {0x5f, 2, 3, 0x1e41, Stamps{true, true, 2}},
		"cable":   {0x1a, -1, 0, 0, Stamps{false, true, -1}},
		"bridge":  {0x18, -1, 0, 0, Stamps{false, false, -1}},
		"old":     {0x5f, 0, 3, 0x39, Stamps{false, true, 0}},
		"no send": {0x5f, 0, 1, 0x1001, Stamps{false, true, 0}},
	} {
		if got := judge(x.stamps, x.clock, x.send, x.receive); got != x.want {
			t.Errorf("%s: %+v, want %+v", name, got, x.want)
		}
	}
}

func TestDecide(t *testing.T) {
	look := func(port string) (Stamps, error) {
		switch port {
		case "eth0":
			return Stamps{Hardware: true, Software: true, Clock: 0}, nil
		case "eth1", "eth1.5", "eth1.6":
			return Stamps{Hardware: true, Software: true, Clock: 1}, nil
		case "veth":
			return Stamps{Software: true}, nil
		case "br0":
			return Stamps{}, nil
		}
		return Stamps{}, errors.New("no such device")
	}
	short := func(ports []Port, broken map[string]bool) string {
		var out []string
		for _, j := range decide(ports, look, broken) {
			s := j.Interface
			switch {
			case j.fault != "":
				s += " fault"
			case j.hardware:
				s += " hardware"
			default:
				s += " software"
				if j.note == "" {
					t.Errorf("%s does not say why it uses the kernel", j.Interface)
				}
			}
			if j.steer {
				s += " steers"
			}
			out = append(out, s)
		}
		return strings.Join(out, ", ")
	}
	server := func(i string) Port { return Port{Interface: i} }
	client := func(i string) Port { return Port{Interface: i, Name: "time-" + i} }
	for _, x := range []struct {
		ports  []Port
		broken string
		want   string
	}{
		{ports: []Port{client("eth0"), server("eth1"), server("veth"), server("br0"), server("gone")}, want: "eth0 hardware, eth1 hardware steers, veth software, br0 fault, gone fault"},
		// One sets the clock of the card for both.
		{ports: []Port{server("eth1"), server("eth1.5")}, want: "eth1 hardware steers, eth1.5 hardware"},
		// The client sets it, also when it comes later, and nobody else can use it.
		{ports: []Port{server("eth1"), client("eth1.5"), client("eth1.6")}, want: "eth1 software, eth1.5 hardware, eth1.6 software"},
		{ports: []Port{client("eth0")}, broken: "eth0", want: "eth0 software"},
	} {
		if got := short(x.ports, map[string]bool{x.broken: true}); got != x.want {
			t.Errorf("got  %s\nwant %s", got, x.want)
		}
	}
}

func TestSettings(t *testing.T) {
	has := func(j job, want ...string) {
		t.Helper()
		s := j.settings("/run/x", 3)
		for _, w := range want {
			if no, ok := strings.CutPrefix(w, "!"); ok == strings.Contains(s, no) {
				t.Errorf("%q in\n%s", w, s)
			}
		}
	}
	s := Port{Interface: "eth1", Domain: 7, Transport: "ethernet", PerSecond: 8, Priority: 50, Neighbors: true}
	has(job{Port: s, hardware: true}, "serverOnly 1\n", "domainNumber 7\n", "logSyncInterval -3\n", "priority1 50\n", "network_transport L2\n", "delay_mechanism P2P\n", "time_stamping hardware\n", "!free_running", "\n[eth1]\n")
	has(job{Port: Port{Interface: "eth1", Transport: "ipv4", PerSecond: 1}}, "logSyncInterval 0\n", "free_running 1\n", "time_stamping software\n", "!P2P")
	c := Port{Interface: "eth1", Name: "x", Transport: "ipv6"}
	has(job{Port: c}, "clientOnly 1\n", "clock_servo refclock_sock\n", "refclock_sock_address /run/x/3.sample\n", "UDPv6", "!serverOnly")
	has(job{Port: c, hardware: true}, "clientOnly 1\n", "step_threshold", "!refclock_sock")
}

func TestQuality(t *testing.T) {
	if q := quality(Clock{}, 37, true); q.class != 248 || q.flags != flagTAI || q.accuracy != 0xfe {
		t.Errorf("a clock that follows nothing claims %+v", q)
	}
	if q := quality(Clock{Source: Receiver, Accuracy: 800e-9}, 37, true); q.class != 6 || q.accuracy != 0x23 || q.source != 0x20 || q.flags != 0x3c {
		t.Errorf("with a receiver: %+v", q)
	}
	// Stamps of the kernel are in UTC.
	if q := quality(Clock{Source: Other, Accuracy: 0.004}, 37, false); q.class != 248 || q.accuracy != 0x2b || q.flags&flagTAI != 0 {
		t.Errorf("with a time server: %+v", q)
	}
	if q := quality(Clock{Source: Other, Accuracy: 90}, 37, false); q.accuracy != 0x31 {
		t.Errorf("very wrong: %+v", q)
	}
}

func TestInterval(t *testing.T) {
	if d := interval([]byte{0xff, 0xff, 0xff, 0xff, 0xfc, 0x18, 0, 0}); d != -time.Microsecond {
		t.Error(d)
	}
}
