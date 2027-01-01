// Package ptp keeps the clock right with PTP (IEEE 1588) and gives the time to
// others with it. LinuxPTP speaks the protocol. This package decides how each
// port stamps packets, runs its programs, and connects them with chrony, which
// alone sets the clock of the firewall.
//
// Each network card with PTP support has a clock of its own. As a client, that
// clock follows the server and chrony gets the difference. As a server, that clock
// follows the one of the firewall.
package ptp

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// Stamps is how a port can note when a packet left or came.
type Stamps struct {
	Hardware bool // in the network card, with its clock
	Software bool // in the kernel
	Clock    int  // number of the clock device, for hardware
}

// Look asks the driver of a port what it can do.
func Look(port string) (Stamps, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return Stamps{}, err
	}
	defer unix.Close(fd)
	// struct ethtool_ts_info in linux/ethtool.h
	info := struct {
		cmd, stamps uint32
		clock       int32
		send        uint32
		_           [3]uint32
		receive     uint32
		_           [3]uint32
	}{cmd: 0x41} // ETHTOOL_GET_TS_INFO
	r := struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}{data: unsafe.Pointer(&info)}
	copy(r.name[:unix.IFNAMSIZ-1], port)
	if _, _, no := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&r))); no != 0 {
		return Stamps{}, no
	}
	return judge(info.stamps, info.clock, info.send, info.receive), nil
}

func judge(stamps uint32, clock int32, send, receive uint32) Stamps {
	const (
		hardware = unix.SOF_TIMESTAMPING_TX_HARDWARE | unix.SOF_TIMESTAMPING_RX_HARDWARE | unix.SOF_TIMESTAMPING_RAW_HARDWARE
		software = unix.SOF_TIMESTAMPING_TX_SOFTWARE | unix.SOF_TIMESTAMPING_RX_SOFTWARE | unix.SOF_TIMESTAMPING_SOFTWARE
		// Numbers of hwtstamp_tx_types and hwtstamp_rx_filters. Cards that only know
		// the first version of PTP are of no use.
		sendOn                                 = 1 << 1
		all, overUDP, overEthernet, versionTwo = 1 << 1, 1 << 6, 1 << 9, 1 << 12
	)
	return Stamps{
		Hardware: stamps&hardware == hardware && clock >= 0 && send&sendOn != 0 && receive&(all|overUDP|overEthernet|versionTwo) != 0,
		Software: stamps&software == software,
		Clock:    int(clock),
	}
}
