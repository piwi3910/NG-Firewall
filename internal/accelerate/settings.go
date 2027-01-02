// Package accelerate makes connections between sites faster. It ends each
// connection on both sides of the line between them, and sends the data over
// that line its own way: with BBR, which does not slow down for every lost
// packet, with the first data in the first packet, and compressed.
//
// The proxy has two sides. On the plain side it stands in for the other end of
// a connection. That side is a network of its own behind an interface in the
// zone of the sites, so policies, inspection and the log see the connection as
// if nobody were in between. On the line side it talks to the proxy at the next
// firewall, with the addresses and ports of the connection, so whatever chooses
// the line for it keeps working.
package accelerate

import (
	"encoding/json"
	"os"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// MarkIn on a packet sends it to the plain side of the proxy. On a
	// connection it says that the client's packets go there.
	MarkIn = 0x00800000
	// MarkOut on a connection says that it comes from the plain side, so its
	// answers go back there. On a packet it says that a packet from another
	// site is for the line side.
	MarkOut = 0x00008000
	// MarkLine is on packets that the line side sends.
	MarkLine = 0x00004000

	// Zone keeps connections on the line side apart in the connection table of
	// the kernel, because they have the same addresses as those on the plain side.
	Zone = 2

	// Tag is the class of service of what one proxy sends to the other. It is
	// one of those for local use. Tunnels between sites hide it from providers.
	Tag = 59

	// LinePort is where connections from other sites arrive on the line side.
	LinePort = model.AccelerationPort
	// HelloPort is where proxies ask each other whether they are there.
	HelloPort = model.AccelerationHelloPort

	plainPort = model.AccelerationPort // in the network of the plain side
)

// Settings is the configuration file of the proxy.
type Settings struct {
	Interface string `json:"interface"` // the end of the plain side on the firewall
	Compress  bool   `json:"compress"`
	Peers     []Peer `json:"peers"`
	// WayMask has the bits of a connection mark with the way out that a policy
	// route chose, and WayBack the one that says it is only for answers.
	WayMask uint32 `json:"wayMask"`
	WayBack uint32 `json:"wayBack"`
}

// Peer is another firewall at the end of a tunnel.
type Peer struct {
	Site    string `json:"site"`
	Tunnel  string `json:"tunnel"`
	Mark    uint32 `json:"mark"` // keeps packets in this tunnel
	Own     string `json:"own"`  // our address in it
	Address string `json:"address"`
}

// Load reads the settings from a file.
func Load(path string) (Settings, error) {
	var s Settings
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	return s, err
}

// Status is what the proxy tells kvguardd.
type Status struct {
	Open  int   `json:"open"`
	Total int64 `json:"total"`
	Busy  bool  `json:"busy"` // it takes no more
	// Sent and Received count bytes: what programs exchange, and what that
	// took on the line.
	Sent         int64    `json:"sent"`
	SentLine     int64    `json:"sentLine"`
	Received     int64    `json:"received"`
	ReceivedLine int64    `json:"receivedLine"`
	Ready        []string `json:"ready"` // sites whose proxy answers
}
