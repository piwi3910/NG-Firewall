package hardware

import (
	"encoding/binary"
	"errors"
	"math"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// module is an SFP or QSFP module in a port.
type module struct {
	api.HardwarePortModule
	hot float64 // degrees at which it gives an alarm, or 0
}

// readModules asks all ports. Copper ports answer at once that they have none.
func (m *Monitor) readModules() {
	found := map[string]*module{}
	for _, dir := range m.glob("sys/class/net/*") {
		if name := filepath.Base(dir); exists(dir + "/device") {
			if x, err := m.module(name); err == nil && x != nil {
				found[name] = x
			}
		}
	}
	m.modules = found
}

const (
	getModuleInfo   = 0x42
	getModuleEeprom = 0x43
	maxEeprom       = 1024
)

// ethtool sends a command of the ethtool interface that begins at p.
func ethtool(fd int, port string, p unsafe.Pointer) error {
	var r struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}
	if len(port) >= len(r.name) {
		return errors.New("name too long")
	}
	copy(r.name[:], port)
	r.data = p
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&r)))
	runtime.KeepAlive(&r)
	if e != 0 {
		return e
	}
	return nil
}

func readModule(port string) (*module, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	info := struct {
		cmd, kind, length uint32
		_                 [8]uint32
	}{cmd: getModuleInfo}
	if err := ethtool(fd, port, unsafe.Pointer(&info)); err != nil {
		return nil, err
	}
	e := struct {
		cmd, magic, offset, length uint32
		data                       [maxEeprom]byte
	}{cmd: getModuleEeprom, length: min(info.length, maxEeprom)}
	if err := ethtool(fd, port, unsafe.Pointer(&e)); err != nil {
		return nil, err
	}
	return parseModule(e.data[:min(e.length, maxEeprom)]), nil
}

// parseModule reads the memory of a module, as SFF-8472 and SFF-8636 say.
func parseModule(b []byte) *module {
	if len(b) < 256 {
		return nil
	}
	word := func(at int) float64 { return float64(binary.BigEndian.Uint16(b[at:])) }
	degrees := func(at int) float64 { return float64(int16(binary.BigEndian.Uint16(b[at:]))) / 256 }
	label := func(from, to int) *string {
		s := strings.TrimSpace(string(b[from:to]))
		if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
			return nil
		}
		return some(s)
	}
	// Power is in tenths of a microwatt.
	dbm := func(v float64) *float64 {
		if v <= 0 {
			return nil
		}
		return tidy(10 * math.Log10(v/10_000))
	}
	x := &module{}
	switch b[0] {
	case 0x03: // SFP
		x.Vendor, x.Part, x.Serial = label(20, 36), label(40, 56), label(68, 84)
		const measures, internal = 0x40, 0x20
		if len(b) < 512 || b[92]&measures == 0 || b[92]&internal == 0 {
			return x
		}
		x.Celsius, x.Volts = tidy(degrees(256+96)), tidy(word(256+98)/10_000)
		x.SendDbm, x.ReceiveDbm, x.ReceiveLowDbm = dbm(word(256+102)), dbm(word(256+104)), dbm(word(256+38))
		x.hot = degrees(256)
	case 0x0c, 0x0d, 0x11: // QSFP
		x.Vendor, x.Part, x.Serial = label(148, 164), label(168, 184), label(196, 212)
		if t := degrees(22); t != 0 {
			x.Celsius, x.Volts = tidy(t), tidy(word(26)/10_000)
		}
		weakest := func(at int) float64 { return min(word(at), word(at+2), word(at+4), word(at+6)) }
		x.ReceiveDbm, x.SendDbm = dbm(weakest(34)), dbm(weakest(50))
	default:
		return nil
	}
	if x.hot < 40 || x.hot > 150 {
		x.hot = 0
	}
	// Copper cables have no light.
	if x.SendDbm == nil && x.ReceiveDbm == nil {
		x.ReceiveLowDbm = nil
	}
	return x
}
