package hardware

import (
	"regexp"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// socket is what the driver of a network card says about its connector.
type socket struct {
	port          uint8 // PORT_... in linux/ethtool.h
	copper, fiber bool  // what it supports
}

func readSocket(port string) (socket, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return socket{}, err
	}
	defer unix.Close(fd)
	// See struct ethtool_link_settings. Three lists of link modes follow it, of at most 127 words each.
	const getLinkSettings, twistedPair, fibre = 0x4c, 1 << 7, 1 << 10
	var s struct {
		cmd, speed          uint32
		duplex, port        uint8
		_                   [5]uint8
		words               int8
		_                   [4]uint8
		_                   [7]uint32
		supported           [127]uint32
		advertised, partner [127]uint32
	}
	s.cmd = getLinkSettings
	// The first answer only says, as a negative number, how long the lists are.
	if err := ethtool(fd, port, unsafe.Pointer(&s)); err != nil {
		return socket{}, err
	}
	if s.words >= 0 {
		return socket{}, errNoAnswer
	}
	s.cmd, s.words = getLinkSettings, -s.words
	if err := ethtool(fd, port, unsafe.Pointer(&s)); err != nil {
		return socket{}, err
	}
	return socket{port: s.port, copper: s.supported[0]&twistedPair != 0, fiber: s.supported[0]&fibre != 0}, nil
}

var (
	sfpModel    = regexp.MustCompile(`(?i)SFP`)
	copperModel = regexp.MustCompile(`(?i)BASE-?T\b|RJ-?45`)
)

// kind tells what one connects to a port, or nil if nothing says it.
//
// The module and the name of the card come before the driver. An Intel X710 without a
// module calls its port "other", and one with a copper module calls it twisted pair.
func (m *Monitor) kind(p *api.HardwarePort, dir string) *api.PortKind {
	if exists(dir+"/phy80211") || exists(dir+"/wireless") {
		return some(api.PortKindWifi)
	}
	if modem(dir) {
		return some(api.PortKindMobile)
	}
	if p.Module != nil {
		return some(api.PortKindSfp)
	}
	if p.Model != nil {
		// A card can have both, and then only the driver knows which port is which.
		switch sfp, copper := sfpModel.MatchString(*p.Model), copperModel.MatchString(*p.Model); {
		case sfp && !copper:
			return some(api.PortKindSfp)
		case copper && !sfp:
			return some(api.PortKindCopper)
		}
	}
	s, err := m.socket(p.Name)
	if err != nil {
		return nil
	}
	const twistedPair, mii, fibre, directAttach = 0, 2, 3, 5
	switch {
	case s.port == fibre || s.port == directAttach:
		return some(api.PortKindSfp)
	case s.port == twistedPair && (s.copper || !s.fiber):
		return some(api.PortKindCopper)
	case s.fiber && !s.copper:
		return some(api.PortKindSfp)
	case s.copper && !s.fiber, s.port == mii && !s.fiber:
		return some(api.PortKindCopper)
	}
	return nil
}
