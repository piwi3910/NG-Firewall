package render

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// Files of chrony, which keeps the clock right and answers devices. The profile
// of Debian lets it read only its own directory.
const (
	ChronyUnit   = "chrony.service"
	ChronyDir    = "/etc/chrony"
	ChronyPrefix = "kvguard"
	ChronyFile   = ChronyDir + "/ngfw.conf"
	ChronyKeys   = ChronyDir + "/kvguard.keys"
	// ChronyCertificate has the certificate and its key for encrypted requests.
	ChronyCertificate = ChronyDir + "/kvguard-certificate.pem"
	// ChronyRun has the sockets through which kvguardd tells what devices say.
	ChronyRun   = "/run/chrony"
	chronyGroup = "_chrony"
	// ntsPort is where devices get what they need for encrypted requests.
	ntsPort = 4460
)

// TimeClock is how chrony names a device, and where it gets its samples.
type TimeClock struct {
	Source api.TimeSource
	// ID and Socket are for the time that the device tells.
	ID, Socket string
	// PulseID and PulseSocket are for the exact start of a second.
	PulseID, PulseSocket string
}

// TimeClocks lists the time sources that do not speak NTP: devices of this machine, and PTP. A receiver
// can have both a time and a pulse. Which it has shows only when it is used.
func TimeClocks(c model.Config) []TimeClock {
	var out []TimeClock
	for n, s := range model.TimeSources(c) {
		if model.AsksServer(s) {
			continue
		}
		t := TimeClock{Source: s}
		if s.Type != api.TimeSourceTypePulse {
			t.ID, t.Socket = fmt.Sprintf("T%02d", n), fmt.Sprintf("%s/%s-%s.sock", ChronyRun, ChronyPrefix, s.Name)
		}
		if s.Type != api.TimeSourceTypeClock && s.Type != api.TimeSourceTypePtp {
			t.PulseID, t.PulseSocket = fmt.Sprintf("P%02d", n), fmt.Sprintf("%s/%s-%s-pulse.sock", ChronyRun, ChronyPrefix, s.Name)
		}
		out = append(out, t)
	}
	return out
}

func timeService(r *Rendered, c model.Config, _ objects.Contents) {
	files := []string{ChronyFile, ChronyCertificate}
	keys := timeKeys(c)
	if keys != "" {
		r.Files[ChronyKeys] = File{Content: header + keys, Mode: 0o640, Group: chronyGroup}
		files = append(files, ChronyKeys)
	}
	r.Files[ChronyFile] = File{Content: chrony(c), Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: ChronyUnit, Files: files})
}

func timeKeys(c model.Config) string {
	var b strings.Builder
	for _, k := range model.List(c.TimeKeys) {
		if s, ok := model.TimeSecret(k); ok {
			fmt.Fprintf(&b, "%s %s HEX:%s\n", k.Id, strings.ToUpper(string(k.Type)), strings.ToUpper(hex.EncodeToString(s)))
		}
	}
	return b.String()
}

// TimeEncrypted adds the certificate for encrypted requests. Without one that is
// readable, chrony would not start, so the setting stays out until then.
func TimeEncrypted(r *Rendered, c model.Config, certificate []byte) {
	if model.Str(c.Ntp.Certificate) == "" || !model.ServesTime(c) || len(certificate) == 0 {
		return
	}
	r.Files[ChronyCertificate] = File{Content: string(certificate), Mode: 0o640, Group: chronyGroup}
	f := r.Files[ChronyFile]
	// The keys of devices stay valid over a restart.
	f.Content += fmt.Sprintf("ntsservercert %[1]s\nntsserverkey %[1]s\nntsdumpdir /var/lib/chrony\nntsratelimit interval 3 burst 8 leak 2\n", ChronyCertificate)
	r.Files[ChronyFile] = f
}

func chrony(c model.Config) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	b.WriteString(header)
	for _, s := range c.Ntp.Servers {
		p("server %s iburst", s)
	}
	nts := false
	for _, s := range model.TimeSources(c) {
		if !model.AsksServer(s) {
			continue
		}
		line := fmt.Sprintf("%s %s iburst", s.Type, model.Str(s.Address))
		if model.Bool(s.Nts) {
			line, nts = line+" nts", true
		} else if k := model.Str(s.Key); k != "" {
			line += " key " + k
		}
		p("%s", line+preferred(s))
	}
	if nts {
		// A machine whose clock lost the time could never check a certificate.
		p("nocerttimecheck 1\nntsdumpdir /var/lib/chrony")
	}
	for _, t := range TimeClocks(c) {
		if t.ID != "" {
			// The message of a receiver comes some tenths of a second late, by an
			// amount that only the maker knows. The delay says so, and then servers
			// on the network and a pulse count more.
			precision, delay := "1e-2", "1.0"
			switch t.Source.Type {
			case api.TimeSourceTypeClock:
				precision, delay = "1e-6", "1e-4"
			case api.TimeSourceTypePtp:
				// It measures the way itself.
				precision, delay = "1e-6", "1e-5"
			}
			prefer := preferred(t.Source)
			if t.PulseID != "" {
				prefer = "" // the pulse is the better half
			}
			p("refclock SOCK %s refid %s poll 3 precision %s delay %s%s", t.Socket, t.ID, precision, delay, prefer)
		}
		if t.PulseID != "" {
			p("refclock SOCK %s refid %s poll 3 precision 1e-6 delay 1e-5%s", t.PulseSocket, t.PulseID, preferred(t.Source))
		}
	}
	if timeKeys(c) != "" {
		p("keyfile %s", ChronyKeys)
	}
	p("driftfile /var/lib/chrony/chrony.drift\nmakestep 1.0 3\nrtcsync\nleapseclist /usr/share/zoneinfo/leap-seconds.list")
	// Only programs on this machine may ask how it goes, through its socket.
	p("cmdport 0")
	if !model.ServesTime(c) {
		p("port 0")
		return b.String()
	}
	// The firewall rules decide which zones reach this. A device gets an answer
	// every two seconds on average, and more after a pause.
	p("allow all\nratelimit interval 1 burst 16 leak 2")
	if model.Bool(c.Ntp.KeepServing) {
		p("local stratum 10")
	}
	return b.String()
}

func preferred(s api.TimeSource) string {
	if model.Bool(s.Prefer) {
		return " prefer"
	}
	return ""
}

func timeInput(c model.Config) []string {
	if model.Str(c.Ntp.Certificate) == "" || !model.ServesTime(c) {
		return nil
	}
	var out []string
	for _, m := range from(model.VrfOf(c), AccessPorts(c, api.ZoneAccessNtp)) {
		out = append(out, fmt.Sprintf("%stcp dport %d accept", m, ntsPort))
	}
	return out
}

// timeRedirect answers devices that ask a time server elsewhere. They see the
// address they asked.
func timeRedirect(c model.Config) []string {
	if !model.Bool(c.Ntp.Intercept) || !model.ServesTime(c) {
		return nil
	}
	return []string{fmt.Sprintf("iifname %s fib daddr type unicast udp dport 123 redirect to :123", quoted(AccessPorts(c, api.ZoneAccessNtp)))}
}
